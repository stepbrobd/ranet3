// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"encoding/binary"
	"slices"
	"sync"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// timeWait frees a leaf-side endpoint in TIME_WAIT for a new connection on
// its four-tuple, which the stack reflects to no forwarder. A lane retains a
// FIN only when the stack acknowledges it, and only for the endpoint that
// consumed it. A bare SYN can then retire that endpoint before delivery.
type timeWait struct {
	mu sync.Mutex
	// fins holds the most recent FIN seen for each tuple, confirmed by the
	// stack's ACK only when it consumed that FIN
	fins  map[stack.TransportEndpointID]finRecord
	order []stack.TransportEndpointID
	limit int
}

type finRecord struct {
	fin       uint32
	endpoint  *tcp.Endpoint
	confirmed bool
}

func newTimeWait(limit int) *timeWait {
	return &timeWait{fins: map[stack.TransportEndpointID]finRecord{}, limit: limit}
}

// segment is the four-tuple, flags and sequence numbers of raw, a TCP
// segment in an unfragmented packet with no IPv6 extension header, and false
// for any other packet
func segment(raw []byte) (id stack.TransportEndpointID, network tcpip.NetworkProtocolNumber, flags header.TCPFlags, seq, fin uint32, ok bool) {
	var body []byte
	switch {
	case len(raw) >= header.IPv4MinimumSize && raw[0]>>4 == 4:
		ihl := int(raw[0]&0x0f) * 4
		if raw[9] != 6 || binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 || len(raw) < ihl {
			return id, 0, 0, 0, 0, false
		}
		id.RemoteAddress, id.LocalAddress = tcpip.AddrFrom4([4]byte(raw[12:16])), tcpip.AddrFrom4([4]byte(raw[16:20]))
		network, body = header.IPv4ProtocolNumber, raw[ihl:]
	case len(raw) >= header.IPv6MinimumSize && raw[0]>>4 == 6:
		if raw[6] != 6 {
			return id, 0, 0, 0, 0, false
		}
		id.RemoteAddress, id.LocalAddress = tcpip.AddrFrom16([16]byte(raw[8:24])), tcpip.AddrFrom16([16]byte(raw[24:40]))
		network, body = header.IPv6ProtocolNumber, raw[40:]
	default:
		return id, 0, 0, 0, 0, false
	}
	if len(body) < header.TCPMinimumSize || len(body) < int(body[12]>>4)*4 {
		return id, 0, 0, 0, 0, false
	}
	tcp := header.TCP(body)
	id.RemotePort, id.LocalPort = tcp.SourcePort(), tcp.DestinationPort()
	seq = tcp.SequenceNumber()
	return id, network, tcp.Flags(), seq, seq + uint32(len(body)-int(tcp.DataOffset())), true
}

// see runs on the lane before raw reaches the stack. A FIN becomes eligible
// only after the stack sends its ACK, and a SYN may retire only that endpoint.
func (w *timeWait) see(s *stack.Stack, raw []byte) bool {
	id, network, flags, seq, fin, ok := segment(raw)
	if !ok {
		return false
	}
	if flags&header.TCPFlagFin != 0 {
		ep, isTCP := s.FindTransportEndpoint(network, tcp.ProtocolNumber, id, nicID).(*tcp.Endpoint)
		if isTCP {
			w.record(id, fin, ep)
		}
		return false
	}
	if flags&(header.TCPFlagSyn|header.TCPFlagAck|header.TCPFlagRst) != header.TCPFlagSyn {
		return false
	}
	w.mu.Lock()
	last, recorded := w.fins[id]
	w.mu.Unlock()
	if !recorded || !last.confirmed || !reuses(last.fin, seq) {
		return false
	}
	ep, isTCP := s.FindTransportEndpoint(network, tcp.ProtocolNumber, id, nicID).(*tcp.Endpoint)
	if !isTCP || ep != last.endpoint || ep.EndpointState() != tcp.StateTimeWait {
		return false
	}
	ep.Abort()
	return true
}

// acknowledge observes the ACK the stack generates after it processes an
// incoming segment. An ACK to an out-of-window FIN names RCV.NXT instead of
// that FIN plus one, and cannot confirm the recorded FIN.
func (w *timeWait) acknowledge(pkt *stack.PacketBuffer) {
	network, body := pkt.NetworkHeader().Slice(), pkt.TransportHeader().Slice()
	if len(body) < header.TCPMinimumSize {
		return
	}
	tcpHeader := header.TCP(body)
	if tcpHeader.Flags()&header.TCPFlagAck == 0 {
		return
	}
	var id stack.TransportEndpointID
	switch {
	case len(network) >= header.IPv4MinimumSize && network[0]>>4 == 4:
		id.LocalAddress = tcpip.AddrFrom4([4]byte(network[12:16]))
		id.RemoteAddress = tcpip.AddrFrom4([4]byte(network[16:20]))
	case len(network) >= header.IPv6MinimumSize && network[0]>>4 == 6:
		id.LocalAddress = tcpip.AddrFrom16([16]byte(network[8:24]))
		id.RemoteAddress = tcpip.AddrFrom16([16]byte(network[24:40]))
	default:
		return
	}
	id.LocalPort, id.RemotePort = tcpHeader.SourcePort(), tcpHeader.DestinationPort()
	w.mu.Lock()
	if record, ok := w.fins[id]; ok && tcpHeader.AckNumber() == record.fin+1 {
		record.confirmed = true
		w.fins[id] = record
	}
	w.mu.Unlock()
}

// record keeps fin as id's pending FIN, the oldest record dropped past the limit
func (w *timeWait) record(id stack.TransportEndpointID, fin uint32, ep *tcp.Endpoint) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, ok := w.fins[id]; !ok {
		w.order = append(w.order, id)
	}
	w.fins[id] = finRecord{fin: fin, endpoint: ep}
	for len(w.order) > w.limit {
		delete(w.fins, w.order[0])
		w.order = w.order[1:]
	}
}

// reuses is the remote-sequence rule gVisor's TIME_WAIT applies to a SYN
// that reopens its connection (RcvNxt < segSeq): the leaf's SYN after
// RCV.NXT, its FIN's plus one, in sequence space. It checks nothing of the
// ISN the stack gives the new connection, which RFC 1122 section 4.2.2.13's
// condition (1) asks of.
func reuses(fin, syn uint32) bool { return int32(syn-(fin+1)) > 0 }

// closedEndpoints keeps endpoints admitted in TIME_WAIT, oldest first.
// Only endpoints still read in TIME_WAIT may give way to the cap.
type closedEndpoints struct {
	mu    sync.Mutex
	queue []*tcp.Endpoint
	limit int
}

// add admits only endpoints read in TIME_WAIT and counts those read there
// before calls to Abort for room. An endpoint can end before Abort takes its
// lock, so the count can include one that has already ended.
func (c *closedEndpoints) add(ep *tcp.Endpoint) int {
	c.mu.Lock()
	if !inTimeWait(ep) {
		c.mu.Unlock()
		return 0
	}
	c.queue = append(c.queue, ep)
	if len(c.queue) > c.limit {
		c.queue = slices.DeleteFunc(c.queue, func(ep *tcp.Endpoint) bool { return !inTimeWait(ep) })
	}
	var aborted []*tcp.Endpoint
	if over := len(c.queue) - c.limit; over > 0 {
		aborted = slices.Clone(c.queue[:over])
		c.queue = slices.Delete(c.queue, 0, over)
	}
	c.mu.Unlock()
	count := 0
	for _, ep := range aborted {
		if inTimeWait(ep) {
			ep.Abort()
			count++
		}
	}
	return count
}

// inTimeWait reports whether ep still holds TIME_WAIT
func inTimeWait(ep *tcp.Endpoint) bool {
	return ep.EndpointState() == tcp.StateTimeWait
}
