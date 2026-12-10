//go:build linux

package discover

import (
	"errors"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"

	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/netutil"
)

// ---- minimal SNMPv2c (BER) --------------------------------------------------

func encLen(n int) []byte {
	switch {
	case n < 128:
		return []byte{byte(n)}
	case n < 256:
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

func tlv(tag byte, content []byte) []byte {
	return append(append([]byte{tag}, encLen(len(content))...), content...)
}

func encInt(n int64) []byte {
	var b []byte
	for {
		b = append([]byte{byte(n)}, b...)
		n >>= 8
		if (n == 0 && b[0]&0x80 == 0) || (n == -1 && b[0]&0x80 != 0) {
			break
		}
	}
	return tlv(0x02, b)
}

func encOID(s string) []byte {
	parts := strings.Split(s, ".")
	nums := make([]int, len(parts))
	for i, p := range parts {
		nums[i], _ = strconv.Atoi(p)
	}
	b := []byte{byte(nums[0]*40 + nums[1])}
	for _, n := range nums[2:] {
		var tmp []byte
		tmp = append(tmp, byte(n&0x7f))
		for n >>= 7; n > 0; n >>= 7 {
			tmp = append([]byte{byte(n&0x7f) | 0x80}, tmp...)
		}
		b = append(b, tmp...)
	}
	return tlv(0x06, b)
}

func snmpMsg(pdu byte, comm string, id int32, oids []string, nonRep, maxRep int) []byte {
	var vbs []byte
	for _, o := range oids {
		vbs = append(vbs, tlv(0x30, append(encOID(o), 0x05, 0x00))...)
	}
	body := encInt(int64(id))
	if pdu == 0xA5 {
		body = append(body, encInt(int64(nonRep))...)
		body = append(body, encInt(int64(maxRep))...)
	} else {
		body = append(body, encInt(0)...)
		body = append(body, encInt(0)...)
	}
	body = append(body, tlv(0x30, vbs)...)
	msg := append(encInt(1), tlv(0x04, []byte(comm))...)
	msg = append(msg, tlv(pdu, body)...)
	return tlv(0x30, msg)
}

func readTLV(b []byte) (tag byte, val, rest []byte, ok bool) {
	if len(b) < 2 {
		return
	}
	tag = b[0]
	l, o := int(b[1]), 2
	if l&0x80 != 0 {
		nb := l & 0x7f
		if nb == 0 || nb > 3 || len(b) < 2+nb {
			return
		}
		l = 0
		for i := 0; i < nb; i++ {
			l = l<<8 | int(b[2+i])
		}
		o = 2 + nb
	}
	if len(b) < o+l {
		return
	}
	return tag, b[o : o+l], b[o+l:], true
}

func decInt(b []byte) int64 {
	var v int64
	if len(b) > 0 && b[0]&0x80 != 0 {
		v = -1
	}
	for _, c := range b {
		v = v<<8 | int64(c)
	}
	return v
}

func decOID(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	parts := []string{strconv.Itoa(int(b[0]) / 40), strconv.Itoa(int(b[0]) % 40)}
	v := 0
	for _, c := range b[1:] {
		v = v<<7 | int(c&0x7f)
		if c&0x80 == 0 {
			parts = append(parts, strconv.Itoa(v))
			v = 0
		}
	}
	return strings.Join(parts, ".")
}

type varbind struct {
	OID string
	Tag byte
	Val []byte
}

func (v varbind) str() string {
	if v.Tag == 0x04 {
		return clip(string(v.Val), 250)
	}
	return ""
}
func (v varbind) num() int64 { return decInt(v.Val) }

func parseResp(b []byte, id int32) ([]varbind, error) {
	_, msg, _, ok := readTLV(b)
	if !ok {
		return nil, errors.New("bad snmp message")
	}
	_, _, msg, ok = readTLV(msg) // version
	if !ok {
		return nil, errors.New("bad snmp version")
	}
	_, _, msg, ok = readTLV(msg) // community
	if !ok {
		return nil, errors.New("bad snmp community")
	}
	tag, pdu, _, ok := readTLV(msg)
	if !ok || tag != 0xA2 {
		return nil, errors.New("not a response")
	}
	_, rid, pdu, ok := readTLV(pdu)
	if !ok || int32(decInt(rid)) != id {
		return nil, errors.New("request id mismatch")
	}
	_, es, pdu, ok := readTLV(pdu)
	if !ok {
		return nil, errors.New("bad pdu")
	}
	_, _, pdu, ok = readTLV(pdu) // error index
	if !ok {
		return nil, errors.New("bad pdu")
	}
	if st := decInt(es); st != 0 {
		return nil, fmt.Errorf("snmp error-status %d", st)
	}
	_, list, _, ok := readTLV(pdu)
	if !ok {
		return nil, errors.New("bad varbind list")
	}
	var out []varbind
	for len(list) > 0 {
		_, vb, rest, ok := readTLV(list)
		if !ok {
			break
		}
		list = rest
		t, oid, vrest, ok := readTLV(vb)
		if !ok || t != 0x06 {
			continue
		}
		vt, vv, _, ok := readTLV(vrest)
		if !ok {
			continue
		}
		out = append(out, varbind{OID: decOID(oid), Tag: vt, Val: vv})
	}
	return out, nil
}

type snmpConn struct {
	e    *Env
	c    net.Conn
	ip   string
	comm string
}

func (s *snmpConn) exch(pdu byte, oids []string, maxRep int) ([]varbind, error) {
	id := rand.Int31()
	req := snmpMsg(pdu, s.comm, id, oids, 0, maxRep)
	var out []varbind
	var err error
	s.e.Probe(s.ip, func() {
		s.c.SetDeadline(time.Now().Add(s.e.Opt.Timeout + time.Second))
		if _, err = s.c.Write(req); err != nil {
			return
		}
		buf := make([]byte, 65535)
		var n int
		if n, err = s.c.Read(buf); err != nil {
			return
		}
		out, err = parseResp(buf[:n], id)
	})
	if err == nil && s.e.Ctx.Err() != nil {
		err = s.e.Ctx.Err()
	}
	return out, err
}

func underOID(oid, base string) bool { return oid == base || strings.HasPrefix(oid, base+".") }

func suffixInts(oid, base string) []int {
	if len(oid) <= len(base)+1 {
		return nil
	}
	var out []int
	for _, p := range strings.Split(oid[len(base)+1:], ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// walk iterates a subtree with GETBULK (falling back to GETNEXT on old agents).
func (s *snmpConn) walk(base string, max int, fn func(v varbind)) error {
	cur, n, bulk := base, 0, true
	for n < max {
		var vbs []varbind
		var err error
		if bulk {
			vbs, err = s.exch(0xA5, []string{cur}, 10)
		} else {
			vbs, err = s.exch(0xA1, []string{cur}, 0)
		}
		if err != nil {
			if n == 0 && bulk && s.e.Ctx.Err() == nil {
				bulk = false
				continue
			}
			return err
		}
		if len(vbs) == 0 {
			return nil
		}
		for _, v := range vbs {
			if v.Tag >= 0x80 || !underOID(v.OID, base) {
				return nil
			}
			fn(v)
			cur = v.OID
			n++
		}
	}
	return nil
}

// ---- the SNMP phase ---------------------------------------------------------

const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID = "1.3.6.1.2.1.1.2.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidSysServices = "1.3.6.1.2.1.1.7.0"
	oidArp         = "1.3.6.1.2.1.4.22.1.2"
	oidFdb         = "1.3.6.1.2.1.17.4.3.1.2"
	oidQFdb        = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	oidBasePortIf  = "1.3.6.1.2.1.17.1.4.1.2"
	oidIfName      = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfDescr     = "1.3.6.1.2.1.2.2.1.2"
	oidLldpRem     = "1.0.8802.1.1.2.1.4.1.1"
)

var netKeywords = []string{"switch", "router", "cisco", "juniper", "mikrotik", "routeros", "aruba", "procurve", "fortigate",
	"fortinet", "pfsense", "ubiquiti", "unifi", "edgeos", "tp-link", "netgear", "d-link", "huawei", "ruijie", "h3c", "dell networking", "extreme"}

// SNMP queries confirmed hosts with the given community strings (read-only
// GET/GETBULK). Answering devices get sysDescr/sysName and, when they look
// like network gear, their ARP, bridge (FDB) and LLDP tables are read. This
// is how hosts in *other* VLANs/subnets and the switch-port wiring are found.
func SNMP(e *Env) error {
	if len(e.Opt.Communities) == 0 {
		return nil
	}
	hosts := e.LiveHosts(true)
	if len(hosts) == 0 {
		return nil
	}
	logx.Infof("snmp: trying %d hosts with %d community string(s)", len(hosts), len(e.Opt.Communities))
	found := 0
	e.ForEach("snmp", len(hosts), 0, func(i int) {
		ip := hosts[i]
		c, err := net.Dial("udp4", net.JoinHostPort(ip.String(), "161"))
		if err != nil {
			return
		}
		defer c.Close()
		sc := &snmpConn{e: e, c: c, ip: ip.String()}
		var vbs []varbind
		for _, comm := range e.Opt.Communities {
			sc.comm = comm
			vbs, err = sc.exch(0xA0, []string{oidSysDescr, oidSysObjectID, oidSysName, oidSysServices}, 0)
			if err == nil && len(vbs) > 0 {
				break
			}
			if errors.Is(err, syscall.ECONNREFUSED) || e.Ctx.Err() != nil {
				return // port closed or cancelled: no point trying other communities
			}
			vbs = nil
		}
		if len(vbs) == 0 {
			return
		}
		found++
		var descr, name, oid string
		var svc int
		for _, v := range vbs {
			switch v.OID {
			case oidSysDescr:
				descr = v.str()
			case oidSysName:
				name = v.str()
			case oidSysServices:
				svc = int(v.num())
			case oidSysObjectID:
				oid = decOID(v.Val)
			}
		}
		id := e.Inv.UpdateIP(ip.String(), "", "snmp", func(h *model.Host) {
			h.AddService("snmp")
			h.SysDescr, h.SysName, h.SysServices = descr, name, svc
			if oid != "" {
				h.AddService("sysoid:" + oid)
			}
		})
		low := strings.ToLower(descr + " " + name)
		isNet := svc&2 != 0 && svc < 64
		for _, k := range netKeywords {
			if strings.Contains(low, k) {
				isNet = true
			}
		}
		walkARP(e, sc, id)
		if isNet {
			walkFDB(e, sc, id)
			walkLLDP(e, sc, id)
		}
	})
	logx.Infof("snmp: %d device(s) answered", found)
	return nil
}

func walkARP(e *Env, sc *snmpConn, selfID string) {
	n := 0
	sc.walk(oidArp, 2048, func(v varbind) {
		s := suffixInts(v.OID, oidArp)
		if len(s) != 5 || len(v.Val) != 6 {
			return
		}
		ip := netip.AddrFrom4([4]byte{byte(s[1]), byte(s[2]), byte(s[3]), byte(s[4])})
		if !netutil.Usable(ip) || !netutil.IsPrivate(ip) {
			return
		}
		e.Inv.UpdateIP(ip.String(), macStr(v.Val), "snmp-arp:"+sc.ip, nil)
		n++
	})
	if n > 0 {
		logx.Debugf("snmp %s: %d ARP rows", sc.ip, n)
	}
}

func walkFDB(e *Env, sc *snmpConn, swID string) {
	macPort := map[string]int{}
	collect := func(base string, skip int) {
		sc.walk(base, 8192, func(v varbind) {
			s := suffixInts(v.OID, base)
			if len(s) != skip+6 {
				return
			}
			m := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", s[skip], s[skip+1], s[skip+2], s[skip+3], s[skip+4], s[skip+5])
			macPort[m] = int(v.num())
		})
	}
	collect(oidFdb, 0)
	if len(macPort) == 0 {
		collect(oidQFdb, 1)
	}
	if len(macPort) == 0 {
		return
	}
	portIf := map[int]int{}
	sc.walk(oidBasePortIf, 1024, func(v varbind) {
		if s := suffixInts(v.OID, oidBasePortIf); len(s) == 1 {
			portIf[s[0]] = int(v.num())
		}
	})
	ifName := map[int]string{}
	sc.walk(oidIfName, 1024, func(v varbind) {
		if s := suffixInts(v.OID, oidIfName); len(s) == 1 {
			ifName[s[0]] = v.str()
		}
	})
	if len(ifName) == 0 {
		sc.walk(oidIfDescr, 1024, func(v varbind) {
			if s := suffixInts(v.OID, oidIfDescr); len(s) == 1 {
				ifName[s[0]] = v.str()
			}
		})
	}
	rows := 0
	for m, p := range macPort {
		if p == 0 {
			continue
		}
		name := ifName[portIf[p]]
		if name == "" {
			name = "port " + strconv.Itoa(p)
		}
		e.Inv.AddFDB(model.FDBEntry{Switch: swID, Port: name, MAC: m})
		rows++
	}
	e.Inv.With(swID, func(h *model.Host) { h.AddService("bridge-fdb") })
	logx.Debugf("snmp %s: %d forwarding-table rows", sc.ip, rows)
}

func walkLLDP(e *Env, sc *snmpConn, swID string) {
	type nb struct {
		chSub, chassis, portID, name string
		chRaw                        []byte
	}
	rem := map[string]*nb{}
	get := func(col int, fn func(n *nb, v varbind)) {
		base := oidLldpRem + "." + strconv.Itoa(col)
		sc.walk(base, 512, func(v varbind) {
			s := suffixInts(v.OID, base)
			if len(s) < 3 {
				return
			}
			k := fmt.Sprint(s)
			if rem[k] == nil {
				rem[k] = &nb{}
			}
			fn(rem[k], v)
		})
	}
	get(5, func(n *nb, v varbind) { n.chRaw = v.Val })
	get(7, func(n *nb, v varbind) {
		if len(v.Val) == 6 {
			n.portID = macStr(v.Val)
		} else {
			n.portID = clip(string(v.Val), 40)
		}
	})
	get(9, func(n *nb, v varbind) { n.name = v.str() })
	for _, n := range rem {
		var id string
		switch {
		case len(n.chRaw) == 6:
			id = e.Inv.UpdateMAC(macStr(n.chRaw), "lldp", func(h *model.Host) {
				if n.name != "" {
					h.SysName = n.name
				}
			})
		case n.name != "":
			id = e.Inv.UpdateName(n.name, "lldp", nil)
		}
		if id != "" && id != swID {
			e.Inv.AddLink(model.Link{A: swID, B: id, Kind: "lldp", Label: n.portID})
		}
	}
}

// BuildTopology turns the collected switch forwarding tables into access
// links: every MAC is attached to the (switch, port) that knows it through the
// fewest other MACs, i.e. the closest access port rather than a trunk.
func BuildTopology(inv *model.Inventory) {
	snap := inv.Snapshot()
	if len(snap.FDB) == 0 {
		return
	}
	cnt := map[[2]string]int{}
	for _, f := range snap.FDB {
		cnt[[2]string{f.Switch, f.Port}]++
	}
	type best struct {
		sw, port string
		n        int
	}
	bm := map[string]best{}
	for _, f := range snap.FDB {
		n := cnt[[2]string{f.Switch, f.Port}]
		if b, ok := bm[f.MAC]; !ok || n < b.n {
			bm[f.MAC] = best{f.Switch, f.Port, n}
		}
	}
	links := 0
	for mac, b := range bm {
		if id, ok := inv.IDByMAC(mac); ok && id != b.sw {
			inv.AddLink(model.Link{A: b.sw, B: id, Kind: "l2", Label: b.port})
			links++
		}
	}
	logx.Infof("topology: %d switch-port links derived from %d forwarding entries", links, len(snap.FDB))
}
