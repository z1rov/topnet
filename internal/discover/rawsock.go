//go:build linux

package discover

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"time"
	"unsafe"
)

const (
	ethPAll  = 0x0003
	ethPARP  = 0x0806
	ethPIP   = 0x0800
	ethPLLDP = 0x88cc

	solPacket           = 263
	packetAddMembership = 1
	packetMrPromisc     = 1
	packetMrAllmulti    = 2

	memNone     = 0
	memPromisc  = 1
	memAllmulti = 2
)

func htons(v uint16) uint16 { return v<<8 | v>>8 }

// openPacket opens an AF_PACKET raw socket bound to ifi (needs root / CAP_NET_RAW).
func openPacket(ifi *net.Interface, proto uint16, mem int, rcvTimeout time.Duration) (int, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(proto)))
	if err != nil {
		return -1, err
	}
	sa := &syscall.SockaddrLinklayer{Protocol: htons(proto), Ifindex: ifi.Index}
	if err := syscall.Bind(fd, sa); err != nil {
		syscall.Close(fd)
		return -1, err
	}
	if mem != memNone {
		var mreq struct {
			ifindex int32
			typ     uint16
			alen    uint16
			addr    [8]byte
		}
		mreq.ifindex = int32(ifi.Index)
		mreq.typ = packetMrPromisc
		if mem == memAllmulti {
			mreq.typ = packetMrAllmulti
		}
		// best effort: membership is dropped automatically when the socket closes
		syscall.Syscall6(syscall.SYS_SETSOCKOPT, uintptr(fd), solPacket, packetAddMembership,
			uintptr(unsafe.Pointer(&mreq)), unsafe.Sizeof(mreq), 0)
	}
	setRcvTimeout(fd, rcvTimeout)
	return fd, nil
}

func setRcvTimeout(fd int, d time.Duration) {
	tv := syscall.NsecToTimeval(d.Nanoseconds())
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
}

func isTimeout(err error) bool {
	return err == syscall.EAGAIN || err == syscall.EWOULDBLOCK || err == syscall.EINTR
}

func be16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }

func macStr(b []byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", b[0], b[1], b[2], b[3], b[4], b[5])
}

func csum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// icmpConn is an ICMP socket: raw when root, otherwise the unprivileged
// "ping socket" (needs net.ipv4.ping_group_range to include our gid).
type icmpConn struct {
	fd  int
	raw bool
}

func openICMP(rcv time.Duration) (*icmpConn, error) {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_ICMP)
	raw := true
	if err != nil {
		fd, err = syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_ICMP)
		raw = false
		if err != nil {
			return nil, err
		}
	}
	setRcvTimeout(fd, rcv)
	return &icmpConn{fd: fd, raw: raw}, nil
}

func (c *icmpConn) Close() { syscall.Close(c.fd) }

func (c *icmpConn) send(dst [4]byte, id, seq uint16, ttl int) error {
	if ttl > 0 {
		syscall.SetsockoptInt(c.fd, syscall.IPPROTO_IP, syscall.IP_TTL, ttl)
	}
	p := make([]byte, 8+32)
	p[0] = 8 // echo request
	binary.BigEndian.PutUint16(p[4:], id)
	binary.BigEndian.PutUint16(p[6:], seq)
	copy(p[8:], "topnet-discovery-probe-0123456789")
	binary.BigEndian.PutUint16(p[2:], csum(p))
	return syscall.Sendto(c.fd, p, 0, &syscall.SockaddrInet4{Addr: dst})
}

// icmpMsg is a decoded ICMP message.
type icmpMsg struct {
	src      [4]byte
	typ, cod byte
	id, seq  uint16 // of the echo (for time-exceeded: of the original echo)
	ttl      int    // TTL of the received packet (raw sockets only)
}

func (c *icmpConn) recv() (icmpMsg, error) {
	buf := make([]byte, 1500)
	n, from, err := syscall.Recvfrom(c.fd, buf, 0)
	if err != nil {
		return icmpMsg{}, err
	}
	var m icmpMsg
	if sa, ok := from.(*syscall.SockaddrInet4); ok {
		m.src = sa.Addr
	}
	b := buf[:n]
	if c.raw {
		if n < 28 {
			return m, fmt.Errorf("short")
		}
		ihl := int(b[0]&0x0f) * 4
		m.ttl = int(b[8])
		copy(m.src[:], b[12:16])
		if n < ihl+8 {
			return m, fmt.Errorf("short")
		}
		b = b[ihl:]
	}
	m.typ, m.cod = b[0], b[1]
	switch m.typ {
	case 0: // echo reply
		m.id, m.seq = uint16(be16(b[4:])), uint16(be16(b[6:]))
	case 3, 11: // unreachable / time exceeded: original IP header + 8 bytes follow
		if len(b) >= 8+20+8 {
			ihl := int(b[8]&0x0f) * 4
			if len(b) >= 8+ihl+8 {
				in := b[8+ihl:]
				m.id, m.seq = uint16(be16(in[4:])), uint16(be16(in[6:]))
			}
		}
	}
	return m, nil
}
