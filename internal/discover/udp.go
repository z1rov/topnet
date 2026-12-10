//go:build linux

package discover

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/netutil"
)

// multicastConn opens a UDP socket whose multicast traffic leaves through the
// scan interface. Replies come back as plain unicast (legacy mDNS / SSDP).
func (e *Env) multicastConn() (*net.UDPConn, error) {
	self4 := e.Self.As4()
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, self4)
			if serr == nil {
				serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
			}
		})
		return serr
	}}
	pc, err := lc.ListenPacket(e.Ctx, "udp4", net.JoinHostPort(e.Self.String(), "0"))
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func listenFor(c *net.UDPConn, d time.Duration, fn func(src netip.Addr, p []byte)) {
	end := time.Now().Add(d)
	buf := make([]byte, 9000)
	for time.Now().Before(end) {
		c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			continue
		}
		fn(from.Addr().Unmap(), buf[:n])
	}
}

var mdnsQueries = []string{
	"_services._dns-sd._udp.local", "_workstation._tcp.local", "_ipp._tcp.local", "_printer._tcp.local",
	"_airplay._tcp.local", "_googlecast._tcp.local", "_smb._tcp.local", "_ssh._tcp.local",
	"_http._tcp.local", "_device-info._tcp.local", "_hap._tcp.local", "_spotify-connect._tcp.local",
}

// MDNS multicasts a handful of DNS-SD queries (12 packets in total) and
// listens for answers: Apple/Linux/printers/TVs/IoT announce names and models.
func MDNS(e *Env) error {
	c, err := e.multicastConn()
	if err != nil {
		return err
	}
	defer c.Close()
	dst := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	for _, q := range mdnsQueries {
		e.Probe("", func() { c.WriteToUDP(buildQuery(q, 12, true), dst) })
	}
	listenFor(c, 5*time.Second, func(src netip.Addr, p []byte) { ingestMDNS(e.Inv, src, p) })
	return nil
}

// SSDP sends one UPnP M-SEARCH and records who answers (routers, TVs, NAS...).
func SSDP(e *Env) error {
	c, err := e.multicastConn()
	if err != nil {
		return err
	}
	defer c.Close()
	msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n"
	e.Probe("", func() { c.WriteToUDP([]byte(msg), &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}) })
	listenFor(c, 4*time.Second, func(src netip.Addr, p []byte) { ingestSSDP(e.Inv, src, "", p) })
	return nil
}

// ---- NetBIOS ---------------------------------------------------------------

var nbstatQuery = func() []byte {
	b := []byte{0x13, 0x37, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20}
	b = append(b, []byte("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")...)
	return append(b, 0, 0, 0x21, 0, 1)
}()

// NBNS asks Windows/Samba-ish hosts for their NetBIOS name table (host name,
// workgroup/domain, file-server and domain-controller roles, real MAC).
func NBNS(e *Env) error {
	var tg []netip.Addr
	snap := e.Inv.Snapshot()
	for _, h := range snap.Hosts {
		ip, err := netip.ParseAddr(h.PrimaryIP())
		if err != nil || h.Self || !h.Confirmed {
			continue
		}
		windowsish := h.HasOpen("tcp", 445) || h.HasOpen("tcp", 139) || h.OS == "windows" || h.OS == "" && (h.TTL > 64 && h.TTL <= 128)
		if windowsish {
			tg = append(tg, ip)
		}
	}
	if len(tg) == 0 {
		return nil
	}
	logx.Infof("nbns: querying %d Windows-like hosts", len(tg))
	e.ForEach("nbns", len(tg), 0, func(i int) {
		ip := tg[i]
		e.Probe(ip.String(), func() {
			c, err := net.DialTimeout("udp4", net.JoinHostPort(ip.String(), "137"), time.Second)
			if err != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(e.Opt.Timeout))
			c.Write(nbstatQuery)
			buf := make([]byte, 1500)
			n, err := c.Read(buf)
			if err != nil {
				return
			}
			parseNBSTAT(e, ip, buf[:n])
		})
	})
	return nil
}

func parseNBSTAT(e *Env, ip netip.Addr, b []byte) {
	// header(12) + name(34) + type(2) class(2) ttl(4) rdlen(2) = 56, then count
	if len(b) < 57 {
		return
	}
	cnt := int(b[56])
	o := 57
	var host, group string
	var fileSrv, dc bool
	for i := 0; i < cnt && o+18 <= len(b); i++ {
		name := strings.TrimRight(string(b[o:o+15]), " \x00")
		suf := b[o+15]
		flags := binary.BigEndian.Uint16(b[o+16:])
		isGroup := flags&0x8000 != 0
		switch {
		case suf == 0x00 && !isGroup && host == "":
			host = name
		case suf == 0x00 && isGroup && group == "":
			group = name
		case suf == 0x20:
			fileSrv = true
		case suf == 0x1c:
			dc = true
		}
		o += 18
	}
	mac := ""
	if o+6 <= len(b) {
		mac = macStr(b[o : o+6])
	}
	e.Inv.UpdateIP(ip.String(), mac, "nbns", func(h *model.Host) {
		h.OS = "windows"
		h.AddName(clip(host, 15))
		if group != "" {
			h.AddService("netbios-domain:" + clip(group, 15))
		}
		if fileSrv {
			h.AddService("smb-server")
		}
		if dc {
			h.AddService("domain-controller")
		}
	})
}

// ---- reverse DNS -----------------------------------------------------------

// DNSPTR resolves names for confirmed hosts (or for every target with -dns-sweep,
// where names without a live host are kept as "unconfirmed").
func DNSPTR(e *Env) error {
	var tg []netip.Addr
	if e.Opt.DNSSweep {
		tg = append(tg, e.Targets...)
		netutil.Shuffle(tg)
	} else {
		tg = e.LiveHosts(true)
	}
	if len(tg) == 0 {
		return nil
	}
	r := net.DefaultResolver
	if e.Opt.DNSServer != "" {
		srv := e.Opt.DNSServer
		if !strings.Contains(srv, ":") {
			srv += ":53"
		}
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, network, srv)
		}}
	}
	logx.Infof("dnsptr: reverse lookups for %d addresses", len(tg))
	e.ForEach("dnsptr", len(tg), 0, func(i int) {
		e.Probe("dns", func() {
			ctx, cancel := context.WithTimeout(e.Ctx, 2*time.Second)
			defer cancel()
			names, err := r.LookupAddr(ctx, tg[i].String())
			if err != nil || len(names) == 0 {
				return
			}
			e.Inv.UpdateIP(tg[i].String(), "", "dns-ptr", func(h *model.Host) {
				for _, n := range names {
					h.AddName(n)
				}
			})
		})
	})
	return nil
}
