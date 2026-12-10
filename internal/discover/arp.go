//go:build linux

package discover

import (
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"topnet/internal/logx"
)

// ARPSweep asks "who has X?" for every on-link target. ARP is answered by the
// network stack itself, so hosts that drop ping/TCP because of firewall rules
// still show up here. Two rounds: the second only re-asks silent addresses.
// Without root it falls back to nudging the kernel (one UDP datagram per host)
// and reading the kernel ARP cache.
func ARPSweep(e *Env) error {
	var targets []netip.Addr
	for _, t := range e.Targets {
		if e.OnLink(t) && t != e.Self {
			targets = append(targets, t)
		}
	}
	if len(targets) == 0 {
		return nil
	}
	fd, err := openPacket(e.Iface, ethPARP, memNone, 200*time.Millisecond)
	if err != nil {
		logx.Warnf("arp: raw socket unavailable (%v) - using kernel-ARP fallback", err)
		return arpKernel(e, targets)
	}
	defer syscall.Close(fd)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() { // receiver
		defer wg.Done()
		buf := make([]byte, 2048)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				continue
			}
			if n < 14+28 || be16(buf[12:]) != ethPARP {
				continue
			}
			a := buf[14:]
			if be16(a[6:]) != 2 { // replies only
				continue
			}
			ip := netip.AddrFrom4([4]byte(a[14:18]))
			if e.OnLink(ip) && ip != e.Self {
				e.Inv.UpdateIP(ip.String(), macStr(a[8:14]), "arp", nil)
			}
		}
	}()

	self4 := e.Self.As4()
	smac := e.Iface.HardwareAddr
	send := func(t netip.Addr) {
		f := make([]byte, 14+28)
		copy(f[0:6], []byte{255, 255, 255, 255, 255, 255})
		copy(f[6:12], smac)
		f[12], f[13] = 0x08, 0x06
		a := f[14:]
		a[1], a[2], a[4], a[5], a[7] = 1, 0x08, 6, 4, 1 // htype=1, ptype=0x0800, hlen=6, plen=4, op=request
		copy(a[8:14], smac)
		copy(a[14:18], self4[:])
		t4 := t.As4()
		copy(a[24:28], t4[:])
		err := syscall.Sendto(fd, f, 0, &syscall.SockaddrLinklayer{Ifindex: e.Iface.Index, Halen: 6, Protocol: htons(ethPARP)})
		if err != nil {
			e.Th.Slow()
		}
	}
	logx.Infof("arp: asking %d on-link addresses (round 1)", len(targets))
	e.ForEach("arp", len(targets), 1, func(i int) {
		e.Probe("", func() { send(targets[i]) })
	})
	if e.Sleep(3 * time.Second) {
		var silent []netip.Addr
		for _, t := range targets {
			if !e.Inv.KnownIP(t.String()) {
				silent = append(silent, t)
			}
		}
		if len(silent) > 0 {
			logx.Infof("arp: round 2 for %d silent addresses", len(silent))
			e.ForEach("arp2", len(silent), 1, func(i int) {
				e.Probe("", func() { send(silent[i]) })
			})
			e.Sleep(3 * time.Second)
		}
	}
	close(stop)
	wg.Wait()
	return nil
}

// arpKernel makes the kernel resolve each address (UDP to the discard port)
// and then reads /proc/net/arp.
func arpKernel(e *Env, targets []netip.Addr) error {
	e.ForEach("arp-kernel", len(targets), 4, func(i int) {
		e.Probe(targets[i].String(), func() {
			c, err := net.DialTimeout("udp4", net.JoinHostPort(targets[i].String(), "9"), 500*time.Millisecond)
			if err == nil {
				c.Write([]byte{0})
				c.Close()
			}
		})
	})
	e.Sleep(2 * time.Second)
	return Local(e) // re-reads the ARP cache
}
