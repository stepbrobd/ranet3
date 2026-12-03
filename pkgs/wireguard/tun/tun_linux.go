/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package tun

/* Implementation of the TUN device interface for linux
 */

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"ranet3.com/pkgs/wireguard/conn"
	"ranet3.com/pkgs/wireguard/rwcancel"
)

const (
	cloneDevicePath = "/dev/net/tun"
	ifReqSize       = unix.IFNAMSIZ + 64
)

type NativeTun struct {
	queues []*tunQueue // queues[0] always exists and is used by Read and Write

	index         int32      // if index
	errors        chan error // async error handling
	events        chan Event // device related events
	netlinkSock   int
	netlinkCancel *rwcancel.RWCancel

	hackListenerClosed      sync.Mutex
	statusListenersShutdown chan struct{}
	batchSize               int
	vnetHdr                 bool

	closeOnce sync.Once

	nameOnce  sync.Once // guards calling initNameCache, which sets following fields
	nameCache string    // name of interface
	nameErr   error

	gro atomic.Int32 // groDisablementFlags for cross-queue access
}

// tunQueue is a single kernel queue of a tun device, and is the [Queue]
// handed out by [NativeTun.Queues].
// An individual tunQueue is not concurrency-safe, but distinct queues can
// be read or written concurrently.
type tunQueue struct {
	tun     *NativeTun
	file    *os.File
	rawConn syscall.RawConn

	writeOpMu   sync.Mutex // writeOpMu guards the following fields
	toWrite     groToWrite
	tcpGROTable *tcpGROTable
	udpGROTable *udpGROTable

	// writev state, so that a write hands rawConn.Write a func bound once
	// in appendQueue rather than a closure that escapes to the heap
	writevFn func(fd uintptr) bool
	wvBufs   [][]byte
	wvIovecs []unix.Iovec
	wvN      int
	wvWant   int
	wvErr    error
}

// writev writes q.wvBufs to fd with writev(2), from an iovec array kept
// across writes, and reports the result in q.wvN and q.wvErr. It is called
// by rawConn.Write with writeOpMu held.
func (q *tunQueue) writev(fd uintptr) bool {
	iovecs := q.wvIovecs[:0]
	q.wvWant = 0
	for _, b := range q.wvBufs {
		var v unix.Iovec
		v.SetLen(len(b))
		q.wvWant += len(b)
		if len(b) > 0 {
			v.Base = &b[0]
		}
		iovecs = append(iovecs, v)
	}
	q.wvIovecs = iovecs
	for {
		r, _, errno := unix.Syscall(unix.SYS_WRITEV, fd, uintptr(unsafe.Pointer(unsafe.SliceData(iovecs))), uintptr(len(iovecs)))
		if errno == unix.EINTR {
			continue // quick retry on interrupt, EINTR is never returned with partial writes
		}
		q.wvN, q.wvErr = int(r), nil
		if errno != 0 {
			q.wvN, q.wvErr = 0, errno
		}
		// the iovecs point into the caller's buffers, which must not stay
		// reachable from the queue once the write returns
		clear(iovecs)
		return errno != unix.EAGAIN // poller retry on "would block"
	}
}

// appendQueue wraps file as a new queue of tun. It must be called before tun is
// published to other goroutines, and only appends on success.
func appendQueue(tun *NativeTun, file *os.File) error {
	q := &tunQueue{
		tun:         tun,
		file:        file,
		tcpGROTable: newTCPGROTable(),
		udpGROTable: newUDPGROTable(),
		toWrite:     newGROToWrite(),
	}
	q.writevFn = q.writev
	var err error
	q.rawConn, err = file.SyscallConn()
	if err != nil {
		return err
	}
	tun.queues = append(tun.queues, q)
	return nil
}

func (q *tunQueue) File() *os.File { return q.file }

// Queues implements [MultiQueueDevice].
func (tun *NativeTun) Queues() []Queue {
	qs := make([]Queue, 0, len(tun.queues))
	for _, q := range tun.queues {
		qs = append(qs, q)
	}
	return qs
}

type groDisablementFlags int

const (
	tcpGRODisabled groDisablementFlags = 1 << iota
	udpGRODisabled
)

func (g *groDisablementFlags) canTCPGRO() bool {
	return (*g)&tcpGRODisabled == 0
}

func (g *groDisablementFlags) canUDPGRO() bool {
	return (*g)&udpGRODisabled == 0
}

func (tun *NativeTun) File() *os.File {
	return tun.queues[0].file
}

func (tun *NativeTun) routineHackListener() {
	defer tun.hackListenerClosed.Unlock()
	/* This is needed for the detection to work across network namespaces
	 * If you are reading this and know a better method, please get in touch.
	 */
	last := 0
	const (
		up   = 1
		down = 2
	)
	for {
		sysconn, err := tun.File().SyscallConn()
		if err != nil {
			return
		}
		err2 := sysconn.Control(func(fd uintptr) {
			_, err = unix.Write(int(fd), nil)
		})
		if err2 != nil {
			return
		}
		switch err {
		case unix.EINVAL:
			if last != up {
				// If the tunnel is up, it reports that write() is
				// allowed but we provided invalid data.
				tun.events <- EventUp
				last = up
			}
		case unix.EIO:
			if last != down {
				// If the tunnel is down, it reports that no I/O
				// is possible, without checking our provided data.
				tun.events <- EventDown
				last = down
			}
		default:
			return
		}
		select {
		case <-time.After(time.Second):
			// nothing
		case <-tun.statusListenersShutdown:
			return
		}
	}
}

func createNetlinkSocket() (int, error) {
	sock, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return -1, err
	}
	saddr := &unix.SockaddrNetlink{
		Family: unix.AF_NETLINK,
		Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR,
	}
	err = unix.Bind(sock, saddr)
	if err != nil {
		return -1, err
	}
	return sock, nil
}

func (tun *NativeTun) routineNetlinkListener() {
	defer func() {
		unix.Close(tun.netlinkSock)
		tun.hackListenerClosed.Lock()
		close(tun.events)
		tun.netlinkCancel.Close()
	}()

	for msg := make([]byte, 1<<16); ; {
		var err error
		var msgn int
		for {
			msgn, _, _, _, err = unix.Recvmsg(tun.netlinkSock, msg[:], nil, 0)
			if err == nil || !rwcancel.RetryAfterError(err) {
				break
			}
			if !tun.netlinkCancel.ReadyRead() {
				tun.errors <- fmt.Errorf("netlink socket closed: %w", err)
				return
			}
		}
		if err != nil {
			tun.errors <- fmt.Errorf("failed to receive netlink message: %w", err)
			return
		}

		select {
		case <-tun.statusListenersShutdown:
			return
		default:
		}

		wasEverUp := false
		for remain := msg[:msgn]; len(remain) >= unix.SizeofNlMsghdr; {

			hdr := *(*unix.NlMsghdr)(unsafe.Pointer(&remain[0]))

			if int(hdr.Len) > len(remain) {
				break
			}

			switch hdr.Type {
			case unix.NLMSG_DONE:
				remain = []byte{}

			case unix.RTM_NEWLINK:
				info := *(*unix.IfInfomsg)(unsafe.Pointer(&remain[unix.SizeofNlMsghdr]))
				remain = remain[hdr.Len:]

				if info.Index != tun.index {
					// not our interface
					continue
				}

				if info.Flags&unix.IFF_RUNNING != 0 {
					tun.events <- EventUp
					wasEverUp = true
				}

				if info.Flags&unix.IFF_RUNNING == 0 {
					// Don't emit EventDown before we've ever emitted EventUp.
					// This avoids a startup race with HackListener, which
					// might detect Up before we have finished reporting Down.
					if wasEverUp {
						tun.events <- EventDown
					}
				}

				tun.events <- EventMTUUpdate

			default:
				remain = remain[hdr.Len:]
			}
		}
	}
}

func getIFIndex(name string) (int32, error) {
	fd, err := unix.Socket(
		unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,
		0,
	)
	if err != nil {
		return 0, err
	}

	defer unix.Close(fd)

	var ifr [ifReqSize]byte
	copy(ifr[:], name)
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.SIOCGIFINDEX),
		uintptr(unsafe.Pointer(&ifr[0])),
	)

	if errno != 0 {
		return 0, errno
	}

	return *(*int32)(unsafe.Pointer(&ifr[unix.IFNAMSIZ])), nil
}

func (tun *NativeTun) setMTU(n int) error {
	name, err := tun.Name()
	if err != nil {
		return err
	}

	// open datagram socket
	fd, err := unix.Socket(
		unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,
		0,
	)
	if err != nil {
		return err
	}

	defer unix.Close(fd)

	req, err := unix.NewIfreq(name)
	if err != nil {
		return fmt.Errorf("unix.NewIfreq(%q): %w", name, err)
	}
	req.SetUint32(uint32(n))
	err = unix.IoctlIfreq(fd, unix.SIOCSIFMTU, req)
	if err != nil {
		return fmt.Errorf("failed to set MTU of TUN device %q: %w", name, err)
	}
	return nil
}

func (tun *NativeTun) MTU() (int, error) {
	name, err := tun.Name()
	if err != nil {
		return 0, err
	}

	// open datagram socket
	fd, err := unix.Socket(
		unix.AF_INET,
		unix.SOCK_DGRAM|unix.SOCK_CLOEXEC,
		0,
	)
	if err != nil {
		return 0, err
	}

	defer unix.Close(fd)

	// do ioctl call

	var ifr [ifReqSize]byte
	copy(ifr[:], name)
	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(unix.SIOCGIFMTU),
		uintptr(unsafe.Pointer(&ifr[0])),
	)
	if errno != 0 {
		return 0, fmt.Errorf("failed to get MTU of TUN device: %w", errno)
	}

	return int(*(*int32)(unsafe.Pointer(&ifr[unix.IFNAMSIZ]))), nil
}

func (tun *NativeTun) Name() (string, error) {
	tun.nameOnce.Do(tun.initNameCache)
	return tun.nameCache, tun.nameErr
}

func (tun *NativeTun) initNameCache() {
	tun.nameCache, tun.nameErr = tun.nameSlow()
}

func (tun *NativeTun) nameSlow() (string, error) {
	return tunNameOf(tun.File())
}

func tunNameOf(file *os.File) (string, error) {
	sysconn, err := file.SyscallConn()
	if err != nil {
		return "", fmt.Errorf("failed to get name of TUN device: %w", err)
	}
	var ifr [ifReqSize]byte
	var errno syscall.Errno
	err = sysconn.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall(
			unix.SYS_IOCTL,
			fd,
			uintptr(unix.TUNGETIFF),
			uintptr(unsafe.Pointer(&ifr[0])),
		)
	})
	if err != nil {
		return "", fmt.Errorf("failed to get name of TUN device: %w", err)
	}
	if errno != 0 {
		return "", fmt.Errorf("failed to get name of TUN device: %w", errno)
	}
	return unix.ByteSliceToString(ifr[:]), nil
}

func (tun *NativeTun) Write(bufs [][]byte, offset int) (int, error) {
	return tun.queues[0].write(bufs, offset)
}

// WriteTo implements [MultiQueueDevice].
func (tun *NativeTun) WriteTo(flow int, bufs [][]byte, offset int) (int, error) {
	return tun.queues[uint(flow)%uint(len(tun.queues))].write(bufs, offset)
}

func (q *tunQueue) write(bufs [][]byte, offset int) (int, error) {
	q.writeOpMu.Lock()
	defer func() {
		q.tcpGROTable.reset()
		q.udpGROTable.reset()
		q.toWrite.reset()
		q.writeOpMu.Unlock()
	}()
	if !q.tun.vnetHdr {
		var errs error
		var accepted []bool
		count, firstFailed := 0, -1
		for i, buf := range bufs {
			packet := buf[offset:]
			n, err := q.file.Write(packet)
			closed := errors.Is(err, syscall.EBADFD)
			if closed {
				err = os.ErrClosed
			}
			if err == nil && n != len(packet) {
				err = io.ErrShortWrite
			}
			if err != nil {
				errs = errors.Join(errs, err)
				if firstFailed < 0 {
					firstFailed = i
				}
				if closed {
					break
				}
				continue
			}
			count++
			if firstFailed >= 0 {
				if accepted == nil {
					accepted = make([]bool, len(bufs))
					for j := range firstFailed {
						accepted[j] = true
					}
				}
				accepted[i] = true
			}
		}
		if accepted != nil {
			return count, &WriteError{Err: errs, Accepted: accepted}
		}
		return count, errs
	}
	if err := handleGRO(
		bufs,
		offset,
		q.tcpGROTable,
		q.udpGROTable,
		groDisablementFlags(q.tun.gro.Load()),
		&q.toWrite,
	); err != nil {
		return 0, err
	}
	var errs error
	var accepted []bool
	count, firstFailed := 0, -1
	for output, nb := range q.toWrite.iovs {
		q.wvBufs = nb
		err := q.rawConn.Write(q.writevFn)
		n, werr := q.wvN, q.wvErr
		if err != nil {
			werr = nil // a poller failure did not run writev
		}
		// err is a poller error, werr is the writev syscall error
		closed := errors.Is(werr, syscall.EBADFD)
		if closed {
			werr = os.ErrClosed
		}
		if err == nil && werr == nil && n != q.wvWant {
			werr = io.ErrShortWrite
		}
		if err != nil || werr != nil {
			errs = errors.Join(errs, err, werr)
			if firstFailed < 0 {
				firstFailed = output
			}
			if err != nil || closed {
				break
			}
			continue
		}
		if firstFailed >= 0 {
			if accepted == nil {
				accepted = make([]bool, len(bufs))
				for i, origin := range q.toWrite.origins {
					if origin < firstFailed {
						accepted[i] = true
						count++
					}
				}
			}
			for i, origin := range q.toWrite.origins {
				if origin == output {
					accepted[i] = true
					count++
				}
			}
		}
	}
	if errs == nil {
		return len(bufs), nil
	}
	if accepted != nil {
		return count, &WriteError{Err: errs, Accepted: accepted}
	}
	return q.partialWrite(bufs, firstFailed, errs)
}

func (q *tunQueue) partialWrite(bufs [][]byte, written int, err error) (int, error) {
	if written == 0 {
		return 0, err
	}
	accepted := make([]bool, len(bufs))
	count := 0
	for i, output := range q.toWrite.origins {
		if output < written {
			accepted[i] = true
			count++
		}
	}
	return count, &WriteError{Err: err, Accepted: accepted}
}

// handleVirtioRead splits in into slab, leaving [ReadPacketSpacing] bytes at
// the front of the first packet, between every adjacent packet, and at the end
// of the last packet. It mutates packets to reflect the size and offset of each
// packet in slab, and returns the number of packets read. A frame it cannot
// split is refused with an error wrapping [ErrInvalidFrame].
func handleVirtioRead(in []byte, slab []byte, packets []ReadPacket) (int, error) {
	var hdr virtioNetHdr
	err := hdr.decode(in)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	in = in[virtioNetHdrLen:]

	options, err := hdr.toGSOOptions()
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}

	// Don't trust HdrLen from the kernel as it can be equal to the length
	// of the entire first packet when the kernel is handling it as part of a
	// FORWARD path. Instead, parse the transport header length and add it onto
	// CsumStart, which is synonymous for IP header length.
	if options.GSOType == GSOUDPL4 {
		options.HdrLen = options.CsumStart + 8
	} else if options.GSOType != GSONone {
		if len(in) <= int(options.CsumStart+12) {
			return 0, fmt.Errorf("%w: packet is too short", ErrInvalidFrame)
		}

		tcpHLen := uint16(in[options.CsumStart+12] >> 4 * 4)
		if tcpHLen < 20 || tcpHLen > 60 {
			// A TCP header must be between 20 and 60 bytes in length.
			return 0, fmt.Errorf("%w: tcp header len is invalid: %d", ErrInvalidFrame, tcpHLen)
		}
		options.HdrLen = options.CsumStart + tcpHLen
	}

	return GSOSplit(in, options, slab, packets, ReadPacketSpacing)
}

// assert that [ReadPacketSpacing] is >= [virtioNetHdrLen], as [NativeTun.Read]
// assumes so, and uses headroom for [virtioNetHdr].
const _ = uint(ReadPacketSpacing - virtioNetHdrLen)

func (tun *NativeTun) Read(slab []byte, packets []ReadPacket) (int, error) {
	return tun.queues[0].Read(slab, packets)
}

func (q *tunQueue) Read(slab []byte, packets []ReadPacket) (int, error) {
	select {
	case err := <-q.tun.errors:
		return 0, err
	default:
		start := ReadPacketSpacing
		if q.tun.vnetHdr {
			start -= virtioNetHdrLen
		}
		readInto := slab[start : len(slab)-ReadPacketSpacing]
		n, err := q.file.Read(readInto)
		if err != nil {
			return 0, readError(err)
		}
		if q.tun.vnetHdr {
			return handleVirtioRead(readInto[:n], slab, packets)
		} else {
			packets[0].Size = n
			packets[0].Offset = ReadPacketSpacing
			return 1, nil
		}
	}
}

// readError maps an error from reading a queue's file to the error Read
// returns.
func readError(err error) error {
	switch {
	case errors.Is(err, syscall.EBADFD):
		return os.ErrClosed
	case errors.Is(err, syscall.EINVAL):
		// The kernel frees a packet it fails to copy out before returning
		// EINVAL, see tun_do_read() in drivers/net/tun.c. The queue stays
		// readable.
		return fmt.Errorf("%w: %w", ErrInvalidFrame, err)
	}
	return err
}

func (tun *NativeTun) Events() <-chan Event {
	return tun.events
}

func (tun *NativeTun) Close() error {
	var err1, err2 error
	tun.closeOnce.Do(func() {
		if tun.statusListenersShutdown != nil {
			close(tun.statusListenersShutdown)
			if tun.netlinkCancel != nil {
				err1 = tun.netlinkCancel.Cancel()
			}
		} else if tun.events != nil {
			close(tun.events)
		}
		for _, q := range tun.queues {
			if cerr := q.file.Close(); cerr != nil && err2 == nil {
				err2 = cerr
			}
		}
	})
	if err1 != nil {
		return err1
	}
	return err2
}

func (tun *NativeTun) BatchSize() int {
	return tun.batchSize
}

// DisableUDPGRO disables UDP GRO if it is enabled. See the GRODevice interface
// for cases where it should be called.
func (tun *NativeTun) DisableUDPGRO() {
	tun.gro.Or(int32(udpGRODisabled))
}

// DisableTCPGRO disables TCP GRO if it is enabled. See the GRODevice interface
// for cases where it should be called.
func (tun *NativeTun) DisableTCPGRO() {
	tun.gro.Or(int32(tcpGRODisabled))
}

const (
	// TODO: support TSO with ECN bits
	tunTCPOffloads = unix.TUN_F_CSUM | unix.TUN_F_TSO4 | unix.TUN_F_TSO6
	tunUDPOffloads = unix.TUN_F_USO4 | unix.TUN_F_USO6
)

func (tun *NativeTun) initFromFlags(name string) error {
	sc, err := tun.File().SyscallConn()
	if err != nil {
		return err
	}
	if e := sc.Control(func(fd uintptr) {
		var (
			ifr *unix.Ifreq
		)
		ifr, err = unix.NewIfreq(name)
		if err != nil {
			return
		}
		err = unix.IoctlIfreq(int(fd), unix.TUNGETIFF, ifr)
		if err != nil {
			return
		}
		got := ifr.Uint16()
		if got&unix.IFF_VNET_HDR != 0 {
			// tunTCPOffloads were added in Linux v2.6. We require their support
			// if IFF_VNET_HDR is set.
			err = unix.IoctlSetInt(int(fd), unix.TUNSETOFFLOAD, tunTCPOffloads)
			if err != nil {
				return
			}
			tun.vnetHdr = true
			tun.batchSize = conn.IdealBatchSize
			// tunUDPOffloads were added in Linux v6.2. We do not return an
			// error if they are unsupported at runtime.
			if unix.IoctlSetInt(int(fd), unix.TUNSETOFFLOAD, tunTCPOffloads|tunUDPOffloads) != nil {
				tun.DisableUDPGRO()
			}
		} else {
			tun.batchSize = 1
		}
	}); e != nil {
		return e
	}
	return err
}

// openTUNFile opens /dev/net/tun and attaches it to name.
func openTUNFile(name string, flags uint16) (*os.File, error) {
	nfd, err := unix.Open(cloneDevicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("CreateTUN(%q) failed; %s does not exist", name, cloneDevicePath)
		}
		return nil, err
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(nfd)
		return nil, err
	}
	ifr.SetUint16(flags)
	err = unix.IoctlIfreq(nfd, unix.TUNSETIFF, ifr)
	if err != nil {
		unix.Close(nfd)
		return nil, err
	}

	err = unix.SetNonblock(nfd, true)
	if err != nil {
		unix.Close(nfd)
		return nil, err
	}

	// Note that the above -- open,ioctl,nonblock -- must happen prior to handing it to netpoll as below this line.
	return os.NewFile(uintptr(nfd), cloneDevicePath), nil
}

// CreateTUN creates a Device with the provided name and MTU.
func CreateTUN(name string, mtu int, opts ...Option) (Device, error) {
	config := defaultConfig()
	for _, opt := range opts {
		opt.apply(&config)
	}
	if config.queues < 1 {
		return nil, fmt.Errorf("%d tun queues requested, must be at least 1", config.queues)
	}
	// IFF_VNET_HDR enables the "tun status hack" via routineHackListener()
	// where a null write will return EINVAL indicating the TUN is up.
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_VNET_HDR)
	if config.queues > 1 || config.multiQueue {
		// all members must declare multiqueue
		flags |= unix.IFF_MULTI_QUEUE
	}
	firstFlags := flags
	if config.exclusive {
		// Only the first queue creates the interface, the others join it.
		firstFlags |= unix.IFF_TUN_EXCL
	}
	first, err := openTUNFile(name, firstFlags)
	if config.queues == 1 && errors.Is(err, unix.EINVAL) {
		// An existing interface refuses a queue whose IFF_MULTI_QUEUE differs
		// from its own, see tun_set_iff() in drivers/net/tun.c.
		first, err = openTUNFile(name, firstFlags^unix.IFF_MULTI_QUEUE)
	}
	if err != nil {
		return nil, err
	}
	files := []*os.File{first}
	closeAll := func() {
		for _, f := range files {
			f.Close()
		}
	}
	if config.queues > 1 {
		// Resolve name wildcards (%d) to not spawn new groups.
		resolved, err := tunNameOf(first)
		if err != nil {
			closeAll()
			return nil, err
		}
		for i := range config.queues - 1 {
			f, err := openTUNFile(resolved, flags)
			if err != nil {
				closeAll()
				return nil, fmt.Errorf("attaching extra tun queue %d of %d: %w", i, config.queues-1, err)
			}
			files = append(files, f)
		}
	}
	return createTUNFromFiles(files, mtu, config)
}

// CreateTUNFromFile creates a Device from an os.File with the provided MTU.
func CreateTUNFromFile(file *os.File, mtu int) (Device, error) {
	return CreateTUNFromFiles([]*os.File{file}, mtu)
}

// CreateTUNFromFiles creates a Device with the provided MTU from one file per
// kernel queue. It satisfies [MultiQueueDevice] when there is more than one.
// Files must be distinct and ownership transfers.
func CreateTUNFromFiles(files []*os.File, mtu int) (Device, error) {
	return createTUNFromFiles(files, mtu, defaultConfig())
}

func createTUNFromFiles(files []*os.File, mtu int, config config) (Device, error) {
	if len(files) == 0 {
		return nil, errors.New("CreateTUNFromFiles requires at least one file")
	}
	tun := &NativeTun{
		events: make(chan Event, 5),
		errors: make(chan error, 5),
	}
	if !config.unmonitored {
		tun.statusListenersShutdown = make(chan struct{})
	}
	// Append every queue before spawning routineHackListener et al.
	for _, file := range files {
		if err := appendQueue(tun, file); err != nil {
			for _, f := range files {
				f.Close()
			}
			return nil, err
		}
	}

	name, err := tun.Name()
	if err != nil {
		tun.Close()
		return nil, err
	}
	// Verify that all fds are attached to the same interface.
	for i, file := range files[1:] {
		got, err := tunNameOf(file)
		if err != nil {
			tun.Close()
			return nil, fmt.Errorf("tun queue %d: %w", i+1, err)
		}
		if got != name {
			tun.Close()
			return nil, fmt.Errorf("tun queue %d is attached to %q, want %q", i+1, got, name)
		}
	}

	// Offload is negotiated once for the whole device, on queue 0.
	if err := tun.initFromFlags(name); err != nil {
		tun.Close()
		return nil, err
	}

	if !config.unmonitored {
		// start event listener
		tun.index, err = getIFIndex(name)
		if err != nil {
			tun.Close()
			return nil, err
		}

		tun.netlinkSock, err = createNetlinkSocket()
		if err != nil {
			tun.Close()
			return nil, err
		}
		tun.netlinkCancel, err = rwcancel.NewRWCancel(tun.netlinkSock)
		if err != nil {
			// No goroutine owns netlinkSock yet, and tun.Close won't reach it.
			unix.Close(tun.netlinkSock)
			tun.Close()
			return nil, err
		}

		tun.hackListenerClosed.Lock()
		go tun.routineNetlinkListener()
		go tun.routineHackListener() // cross namespace
	}

	err = tun.setMTU(mtu)
	if err != nil {
		tun.Close()
		return nil, err
	}

	return tun, nil
}

// CreateUnmonitoredTUNFromFD creates a Device from the provided file
// descriptor.
func CreateUnmonitoredTUNFromFD(fd int) (Device, string, error) {
	// See openTUNFile: this must precede os.NewFile.
	err := unix.SetNonblock(fd, true)
	if err != nil {
		unix.Close(fd)
		return nil, "", err
	}
	file := os.NewFile(uintptr(fd), "/dev/tun")
	tun := &NativeTun{
		events: make(chan Event, 5),
		errors: make(chan error, 5),
	}
	if err := appendQueue(tun, file); err != nil {
		file.Close()
		return nil, "", err
	}
	name, err := tun.Name()
	if err != nil {
		tun.Close()
		return nil, "", err
	}
	err = tun.initFromFlags(name)
	if err != nil {
		tun.Close()
		return nil, "", err
	}
	return tun, name, nil
}

// SetGSOMaxSegs sets the most segments the kernel puts in one GSO frame it
// hands to the Device. Given fewer packets than a frame has segments, Read
// returns the segments that fit together with [ErrTooManySegments]. Those
// remain valid, but the rest of the frame is lost, so callers pass
// [Device.BatchSize].
func (tun *NativeTun) SetGSOMaxSegs(n int) error {
	name, err := tun.Name()
	if err != nil {
		return err
	}
	index, err := getIFIndex(name)
	if err != nil {
		return err
	}
	// A socket of its own, since the event listener's joins multicast groups
	// whose messages would precede the ack.
	sock, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return err
	}
	defer unix.Close(sock)

	req := struct {
		hdr  unix.NlMsghdr
		info unix.IfInfomsg
		attr unix.RtAttr
		segs uint32
	}{
		hdr:  unix.NlMsghdr{Type: unix.RTM_NEWLINK, Flags: unix.NLM_F_REQUEST | unix.NLM_F_ACK},
		info: unix.IfInfomsg{Family: unix.AF_UNSPEC, Index: index},
		attr: unix.RtAttr{Len: unix.SizeofRtAttr + 4, Type: unix.IFLA_GSO_MAX_SEGS},
		segs: uint32(n),
	}
	req.hdr.Len = uint32(unsafe.Sizeof(req))
	err = unix.Sendto(sock, (*[unsafe.Sizeof(req)]byte)(unsafe.Pointer(&req))[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	if err != nil {
		return err
	}

	// The reply is an NLMSG_ERROR whose error is zero for an ack. A refusal
	// also carries the request, which this buffer cuts off.
	var reply struct {
		hdr unix.NlMsghdr
		err unix.NlMsgerr
	}
	got, _, err := unix.Recvfrom(sock, (*[unsafe.Sizeof(reply)]byte)(unsafe.Pointer(&reply))[:], 0)
	if err != nil {
		return err
	}
	if got < int(unsafe.Sizeof(reply)) || reply.hdr.Type != unix.NLMSG_ERROR {
		return fmt.Errorf("unexpected reply of type %d to RTM_NEWLINK", reply.hdr.Type)
	}
	if reply.err.Error != 0 {
		return unix.Errno(-reply.err.Error)
	}
	return nil
}
