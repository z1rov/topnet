//go:build linux

package discover

import (
	"bytes"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/netutil"
)

// Passive listens on the interface until e.Ctx is cancelled. It never sends a
// packet. It learns hosts from ARP, any IPv4 traffic, DHCP, mDNS, SSDP, LLDP,
// CDP and STP frames, plus open TCP ports (SYN/ACK) and aggregated flows.
func Passive(e *Env) error {
	mem := memAllmulti
	if e.Opt.Promisc {
		mem = memPromisc
	}
	fd, err := openPacket(e.Iface, ethPAll, mem, 500*time.Millisecond)
	if err != nil {
		return fmt.Errorf("passive capture needs root or CAP_NET_RAW: %w", err)
	}
	defer syscall.Close(fd)
	s := &sniffer{e: e}
	copy(s.selfMAC[:], e.Iface.HardwareAddr)
	buf := make([]byte, 65536)
	frames := 0
	for e.Ctx.Err() == nil {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil {
			if isTimeout(err) {
				continue
			}
			return err
		}
		frames++
		s.handle(buf[:n])
	}
	logx.Infof("passive: processed %d frames", frames)
	return nil
}

type sniffer struct {
	e       *Env
	selfMAC [6]byte
}

func (s *sniffer) selfID() string {
	id, _ := s.e.Inv.IDByIP(s.e.Self.String())
	return id
}

func (s *sniffer) handle(f []byte) {
	if len(f) < 14 || bytes.Equal(f[6:12], s.selfMAC[:]) {
		return
	}
	src := f[6:12]
	et := be16(f[12:])
	off := 14
	if et == 0x8100 || et == 0x88a8 {
		if len(f) < 18 {
			return
		}
		et = be16(f[16:])
		off = 18
	}
	switch {
	case et == ethPARP:
		s.arp(f[off:])
	case et == ethPIP:
		s.ipv4(src, f[off:])
	case et == ethPLLDP:
		s.lldp(src, f[off:])
	case et <= 1500 && len(f) >= off+et && et >= 8:
		s.llc(src, f[off:off+et])
	}
}

func (s *sniffer) arp(b []byte) {
	if len(b) < 28 {
		return
	}
	ip := netip.AddrFrom4([4]byte(b[14:18]))
	if !netutil.Usable(ip) || !netutil.IsPrivate(ip) {
		return
	}
	s.e.Inv.UpdateIP(ip.String(), macStr(b[8:14]), "passive:arp", nil)
}

func (s *sniffer) ipv4(srcMAC, b []byte) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return
	}
	ihl := int(b[0]&0x0f) * 4
	tot := be16(b[2:])
	if ihl < 20 || tot < ihl || len(b) < ihl {
		return
	}
	if tot > len(b) {
		tot = len(b)
	}
	ttl, proto := int(b[8]), b[9]
	src := netip.AddrFrom4([4]byte(b[12:16]))
	dst := netip.AddrFrom4([4]byte(b[16:20]))
	frag := be16(b[6:]) & 0x1fff
	var l4 []byte
	if frag == 0 {
		l4 = b[ihl:tot]
	}
	sp, dp := 0, 0
	if (proto == 6 || proto == 17) && len(l4) >= 8 {
		sp, dp = be16(l4), be16(l4[2:])
	}
	inv := s.e.Inv
	if netutil.Usable(src) && netutil.IsPrivate(src) {
		mac, t := "", 0
		if s.e.OnLink(src) {
			mac, t = macStr(srcMAC), ttl
		}
		var openPort int
		if proto == 6 && len(l4) >= 14 && l4[13]&0x12 == 0x12 {
			openPort = sp
		}
		inv.UpdateIP(src.String(), mac, "passive", func(h *model.Host) {
			if t > 0 && h.TTL == 0 {
				h.TTL = t
			}
			if openPort > 0 {
				h.AddPort(model.Port{Proto: "tcp", Port: openPort, State: "open"})
			}
		})
	}
	// aggregated flow
	lbl := func(a netip.Addr) string {
		switch {
		case a.IsMulticast():
			return "multicast"
		case a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) || a.IsUnspecified():
			return "broadcast"
		case netutil.IsPrivate(a):
			return a.String()
		}
		return model.InternetID
	}
	name := map[byte]string{1: "icmp", 6: "tcp", 17: "udp"}[proto]
	if name == "" {
		name = fmt.Sprintf("ip/%d", proto)
	}
	port := 0
	if sp > 0 || dp > 0 {
		port = sp
		if dp != 0 && (dp < sp || sp == 0) {
			port = dp
		}
		if port >= 10000 {
			port = 0
		}
	}
	inv.AddFlow(model.Flow{Src: lbl(src), Dst: lbl(dst), Proto: name, Port: port, Packets: 1, Bytes: tot})
	// application protocols
	if proto == 17 && len(l4) > 8 {
		pl := l4[8:]
		switch {
		case sp == 67 || sp == 68 || dp == 67 || dp == 68:
			ingestDHCP(inv, src, pl)
		case sp == 5353 || dp == 5353:
			ingestMDNS(inv, src, pl)
		case dp == 1900 || sp == 1900:
			m := ""
			if s.e.OnLink(src) {
				m = macStr(srcMAC)
			}
			ingestSSDP(inv, src, m, pl)
		}
	}
}

// ---- LLDP -----------------------------------------------------------------

func lldpString(sub byte, d []byte) string {
	if len(d) == 6 && (sub == 3 || sub == 4) {
		return macStr(d)
	}
	return clip(string(d), 60)
}

func (s *sniffer) lldp(src, b []byte) {
	var chSub, pSub byte
	var chassis, portID []byte
	var sysName, sysDesc string
	var caps int
	var mgmt netip.Addr
	for o := 0; o+2 <= len(b); {
		h := be16(b[o:])
		t, l := h>>9, h&0x1ff
		o += 2
		if t == 0 || o+l > len(b) {
			break
		}
		v := b[o : o+l]
		switch t {
		case 1:
			if l > 1 {
				chSub, chassis = v[0], v[1:]
			}
		case 2:
			if l > 1 {
				pSub, portID = v[0], v[1:]
			}
		case 5:
			sysName = clip(string(v), 60)
		case 6:
			sysDesc = clip(string(v), 200)
		case 7:
			if l >= 4 {
				caps = be16(v[2:]) // enabled capabilities
			}
		case 8:
			if l >= 7 && v[1] == 1 && v[0] == 5 {
				mgmt = netip.AddrFrom4([4]byte(v[2:6]))
			}
		}
		o += l
	}
	chMAC := ""
	if chSub == 4 && len(chassis) == 6 {
		chMAC = macStr(chassis)
	}
	fn := func(h *model.Host) {
		if sysName != "" {
			h.SysName = sysName
		}
		if sysDesc != "" {
			h.SysDescr = sysDesc
		}
		for bit, n := range map[int]string{0x02: "repeater", 0x04: "bridge", 0x08: "wlan-ap", 0x10: "router", 0x20: "phone", 0x80: "station"} {
			if caps&bit != 0 {
				h.AddService("lldp-cap:" + n)
			}
		}
	}
	var id string
	switch {
	case chMAC != "":
		id = s.e.Inv.UpdateMAC(chMAC, "lldp", fn)
	case sysName != "":
		id = s.e.Inv.UpdateName(sysName, "lldp", fn)
	default:
		id = s.e.Inv.UpdateMAC(macStr(src), "lldp", fn)
	}
	if mgmt.IsValid() && netutil.Usable(mgmt) {
		mid := s.e.Inv.UpdateIP(mgmt.String(), chMAC, "lldp", nil)
		if mid != "" {
			id = mid
		}
	}
	if me := s.selfID(); me != "" && id != "" {
		s.e.Inv.AddLink(model.Link{A: me, B: id, Kind: "lldp", Label: lldpString(pSub, portID)})
	}
}

// ---- LLC: STP and CDP -------------------------------------------------------

func (s *sniffer) llc(src, b []byte) {
	switch {
	case b[0] == 0x42 && b[1] == 0x42 && len(b) >= 38 && b[3] == 0 && b[4] == 0 && b[6] == 0: // STP config BPDU
		bridge := macStr(b[3+2+1+1+1+8+4+2 : 3+2+1+1+1+8+4+2+6])
		id := s.e.Inv.UpdateMAC(bridge, "stp", func(h *model.Host) { h.AddService("stp-bridge") })
		if me := s.selfID(); me != "" && id != "" {
			s.e.Inv.AddLink(model.Link{A: me, B: id, Kind: "l2", Label: "stp"})
		}
	case b[0] == 0xaa && b[1] == 0xaa && len(b) >= 12 && b[3] == 0 && b[4] == 0 && b[5] == 0x0c && b[6] == 0x20 && b[7] == 0x00:
		s.cdp(src, b[8:])
	}
}

func (s *sniffer) cdp(src, b []byte) {
	if len(b) < 4 {
		return
	}
	var devID, platform, version, port string
	var caps int
	var ip netip.Addr
	for o := 4; o+4 <= len(b); {
		t, l := be16(b[o:]), be16(b[o+2:])
		if l < 4 || o+l > len(b) {
			break
		}
		v := b[o+4 : o+l]
		switch t {
		case 1:
			devID = clip(string(v), 60)
		case 2:
			if len(v) >= 4+8 && v[4] == 1 && v[5] == 1 && v[6] == 0xcc && be16(v[7:]) == 4 {
				ip = netip.AddrFrom4([4]byte(v[9:13]))
			}
		case 3:
			port = clip(string(v), 40)
		case 4:
			if len(v) >= 4 {
				caps = int(v[3]) | int(v[2])<<8
			}
		case 5:
			version = clip(string(v), 120)
		case 6:
			platform = clip(string(v), 60)
		}
		o += l
	}
	fn := func(h *model.Host) {
		if devID != "" {
			h.SysName = strings.SplitN(devID, ".", 2)[0]
		}
		if platform != "" || version != "" {
			h.SysDescr = strings.TrimSpace(platform + " " + version)
		}
		for bit, n := range map[int]string{0x01: "router", 0x02: "bridge", 0x08: "bridge", 0x10: "station", 0x40: "repeater"} {
			if caps&bit != 0 {
				h.AddService("cdp-cap:" + n)
			}
		}
	}
	var id string
	if ip.IsValid() && netutil.Usable(ip) {
		id = s.e.Inv.UpdateIP(ip.String(), macStr(src), "cdp", fn)
	} else if devID != "" {
		id = s.e.Inv.UpdateName(devID, "cdp", fn)
	} else {
		id = s.e.Inv.UpdateMAC(macStr(src), "cdp", fn)
	}
	if me := s.selfID(); me != "" && id != "" {
		s.e.Inv.AddLink(model.Link{A: me, B: id, Kind: "lldp", Label: port})
	}
}
