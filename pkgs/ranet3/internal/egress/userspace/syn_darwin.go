// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package userspace

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

type synMonitor struct {
	fd   int
	dlt  int
	data []byte
}

// openSynMonitor starts watching the interface that owns source before the
// dial transmits. Without a readable capture, no ICMP is attributed to it.
func openSynMonitor(source netip.Addr) *synMonitor {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			if ip, ok := address.(*net.IPNet); ok {
				if addr, valid := netip.AddrFromSlice(ip.IP); valid && addr.Unmap() == source.Unmap() {
					return attachSynMonitor(iface.Name)
				}
			}
		}
	}
	return nil
}

func attachSynMonitor(name string) *synMonitor {
	fd := -1
	for i := 0; fd < 0; i++ {
		opened, err := unix.Open(fmt.Sprintf("/dev/bpf%d", i), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err == nil {
			fd = opened
		} else if !errors.Is(err, unix.EBUSY) {
			return nil
		}
	}
	defer func() {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
	}()
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCSBLEN, synCaptureBytes); err != nil {
		return nil
	}
	var request [unix.IFNAMSIZ + 16]byte
	copy(request[:], name)
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), unix.BIOCSETIF, uintptr(unsafe.Pointer(&request[0]))); errno != 0 {
		return nil
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCSSEESENT, 1); err != nil {
		return nil
	}
	if err := unix.IoctlSetPointerInt(fd, unix.BIOCIMMEDIATE, 1); err != nil {
		return nil
	}
	dlt, err := unix.IoctlGetInt(fd, unix.BIOCGDLT)
	if err != nil {
		return nil
	}
	size, err := unix.IoctlGetInt(fd, unix.BIOCGBLEN)
	if err != nil {
		return nil
	}
	monitor := &synMonitor{fd: fd, dlt: dlt, data: make([]byte, size)}
	fd = -1
	return monitor
}

// capture reads buffered outgoing SYNs. A busy or unreadable capture cannot
// establish that no old SYN remains before a reused tuple is registered.
func (d *dialErrors) capture() bool {
	drained := true
	for _, monitor := range d.monitors {
		if monitor == nil {
			continue
		}
		empty := false
		for range synDrainReads {
			n, err := unix.Read(monitor.fd, monitor.data)
			if errors.Is(err, unix.EAGAIN) {
				empty = true
				break
			}
			if err != nil || n == 0 {
				break
			}
			for frames := monitor.data[:n]; len(frames) >= unix.SizeofBpfHdr; {
				captured := int(binary.NativeEndian.Uint32(frames[unsafe.Offsetof(unix.BpfHdr{}.Caplen):]))
				header := int(binary.NativeEndian.Uint16(frames[unsafe.Offsetof(unix.BpfHdr{}.Hdrlen):]))
				if header < unix.SizeofBpfHdr || header+captured > len(frames) {
					break
				}
				from, to, sequence, ok := capturedSYN(frames[header:header+captured], monitor.dlt)
				if ok {
					for _, queue := range d.queues[to] {
						if queue.local == from && queue.eligible {
							queue.syn, queue.sent = sequence, true
						}
					}
				}
				frames = frames[min(len(frames), (header+captured+unix.BPF_ALIGNMENT-1)&^(unix.BPF_ALIGNMENT-1)):]
			}
		}
		drained = drained && empty
	}
	return drained
}

func (d *dialErrors) closeMonitors() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, monitor := range d.monitors {
		if monitor != nil {
			_ = unix.Close(monitor.fd)
		}
	}
	clear(d.monitors)
}

func capturedSYN(frame []byte, dlt int) (from, to netip.AddrPort, sequence uint32, ok bool) {
	switch dlt {
	case unix.DLT_NULL:
		if len(frame) < 4 {
			return
		}
		frame = frame[4:]
	case unix.DLT_EN10MB:
		if len(frame) < 14 || (binary.BigEndian.Uint16(frame[12:14]) != 0x0800 && binary.BigEndian.Uint16(frame[12:14]) != 0x86dd) {
			return
		}
		frame = frame[14:]
	case unix.DLT_RAW:
	default:
		return
	}
	if len(frame) < 20 {
		return
	}
	at := 0
	switch frame[0] >> 4 {
	case 4:
		at = int(frame[0]&0xf) * 4
		if at < 20 || frame[9] != 6 || binary.BigEndian.Uint16(frame[6:8])&0x3fff != 0 {
			return
		}
	case 6:
		if len(frame) < 40 {
			return
		}
		var protocol byte
		var fragmented bool
		at, protocol, fragmented, ok = icmp6At(frame)
		if !ok || fragmented || protocol != 6 {
			return from, to, 0, false
		}
	default:
		return
	}
	if len(frame) < at+20 || frame[at+13]&0x12 != 0x02 {
		return from, to, 0, false
	}
	source, destination := packetAddresses(frame)
	from = netip.AddrPortFrom(source, binary.BigEndian.Uint16(frame[at:]))
	to = netip.AddrPortFrom(destination, binary.BigEndian.Uint16(frame[at+2:]))
	return from, to, binary.BigEndian.Uint32(frame[at+4:]), true
}
