// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// errorQueue is a dial's share of the errors the exit's ICMP sockets read on
// darwin. Only an error quoting this dial's transmitted SYN reaches it.
type errorQueue struct {
	sockets  *icmpSockets
	fd       int
	held     bool
	server   netip.AddrPort
	local    netip.AddrPort
	syn      uint32
	eligible bool
	sent     bool
	caught   chan icmpError
}

// queue is a dial's share of the errors the exit's ICMP sockets read
func (s *icmpSockets) queue() errorQueue { return errorQueue{sockets: s} }

// open holds a descriptor of fd, a dial's socket toward server, and has the
// errors about it handed here
func (q *errorQueue) open(fd int, server netip.AddrPort) error {
	held, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	q.fd, q.held, q.server, q.caught = held, true, server, make(chan icmpError, 1)
	if sa, err := unix.Getsockname(fd); err == nil {
		q.local = sockaddrPort(sa)
	}
	q.sockets.dials.add(q)
	return nil
}

// read is the first ICMP error about the dial, false where none came. For a
// dial failure an ICMP error may have caused, it reads what the family's
// socket holds itself and waits up to dialErrorWait, since XNU ends the dial
// before it hands the message to the ICMP sockets.
func (q *errorQueue) read(failure error) (icmpError, bool) {
	if !q.held {
		return icmpError{}, false
	}
	select {
	case e := <-q.caught:
		return e, true
	default:
	}
	if failure == nil || !icmpErrno(failure) {
		return icmpError{}, false
	}
	q.sockets.drain(q.server.Addr().Is6())
	timer := time.NewTimer(dialErrorWait)
	defer timer.Stop()
	select {
	case e := <-q.caught:
		return e, true
	case <-timer.C:
		return icmpError{}, false
	}
}

// close stops the errors about the dial, which a connection it opened takes
// as nothing (RFC 5382 REQ-10), and gives its descriptor back. It returns
// nil, since XNU keeps an ICMP error about an open connection apart from the
// socket's error (connectionFailed).
func (q *errorQueue) close() error {
	if q.held {
		q.sockets.dials.remove(q)
		_ = unix.Close(q.fd)
		q.held = false
	}
	return nil
}

// connectionFailed is whether the host ended the connection of fd, a dialed
// socket, for an error: a reset, or the host giving the connection up. XNU
// keeps an ICMP error about an open connection as the connection's soft
// error, apart from the socket's error that SO_ERROR reads.
func connectionFailed(fd uintptr) bool {
	errno, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ERROR)
	return err == nil && errno != 0
}

// drain takes every message the family's socket bound to no address holds,
// without waiting, beside that socket's reader, which waits on it
func (s *icmpSockets) drain(ipv6 bool) {
	s.mu.Lock()
	socket := s.families[family(ipv6)].sockets[netip.Addr{}]
	s.mu.Unlock()
	if socket == nil {
		return
	}
	buf := buffers[1].Get().(*[]byte)
	defer buffers[1].Put(buf)
	for {
		n, from, err := socket.receive((*buf)[:cap(*buf)], false)
		if err != nil {
			return
		}
		s.take(socket, (*buf)[:n], from)
	}
}

// dialErrors holds the dials the TCP relay is making, by server, and the
// outbound SYNs captured before their errors are matched
type dialErrors struct {
	mu       sync.Mutex
	queues   map[netip.AddrPort][]*errorQueue
	monitors map[netip.Addr]*synMonitor
}

func (d *dialErrors) add(q *errorQueue) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.monitors == nil {
		d.monitors = make(map[netip.Addr]*synMonitor)
	}
	if _, known := d.monitors[q.local.Addr()]; !known {
		d.monitors[q.local.Addr()] = openSynMonitor(q.local.Addr())
		if d.monitors[q.local.Addr()] == nil {
			slog.Warn("egress userspace exit cannot capture outbound TCP SYNs, so it drops unmatched ICMP errors")
		}
	}
	q.eligible = d.capture() && d.monitors[q.local.Addr()] != nil
	d.queues[q.server] = append(d.queues[q.server], q)
}

func (d *dialErrors) remove(q *errorQueue) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if queues := slices.DeleteFunc(d.queues[q.server], func(held *errorQueue) bool { return held == q }); len(queues) > 0 {
		d.queues[q.server] = queues
	} else {
		delete(d.queues, q.server)
	}
}

// take hands an error quoting a transmitted SYN to its dial. A truncated
// quote or a SYN from a previous use of the same tuple reaches no dial.
func (d *dialErrors) take(q quotedError) bool {
	if q.protocol != 6 || !q.synKnown {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.capture()
	for _, queue := range d.queues[q.to] {
		if !queue.sent || !q.quotesSYN(queue.local, queue.syn) {
			continue
		}
		select {
		case queue.caught <- q.icmpError:
		default:
		}
		return true
	}
	return false
}

// watchErrors queues nothing, since XNU keeps no error queue: the exit's ICMP
// sockets read the errors
func watchErrors(int, bool) error { return nil }

// drainErrors finds no error, since XNU keeps no error queue
func drainErrors(int, []byte, func(icmpError, []byte, bool)) {}
