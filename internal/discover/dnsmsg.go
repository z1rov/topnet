//go:build linux

package discover

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// Minimal DNS wire-format reader/writer, enough for mDNS answers.

type dnsRR struct {
	Name string
	Type int
	Data []byte // raw rdata
	Text string // decoded for PTR/SRV target
	IP   netip.Addr
	TXT  []string
}

func dnsName(msg []byte, off int) (string, int) {
	var parts []string
	ptrEnd, jumps := -1, 0
	for off < len(msg) {
		l := int(msg[off])
		switch {
		case l == 0:
			if ptrEnd < 0 {
				ptrEnd = off + 1
			}
			return strings.Join(parts, "."), ptrEnd
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) || jumps > 10 {
				return "", len(msg)
			}
			if ptrEnd < 0 {
				ptrEnd = off + 2
			}
			off = int(binary.BigEndian.Uint16(msg[off:]) & 0x3FFF)
			jumps++
		default:
			if off+1+l > len(msg) {
				return "", len(msg)
			}
			parts = append(parts, string(msg[off+1:off+1+l]))
			off += 1 + l
		}
	}
	return "", len(msg)
}

// parseDNS returns all answer/authority/additional records.
func parseDNS(msg []byte) []dnsRR {
	if len(msg) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	rrs := int(binary.BigEndian.Uint16(msg[6:])) + int(binary.BigEndian.Uint16(msg[8:])) + int(binary.BigEndian.Uint16(msg[10:]))
	off := 12
	for i := 0; i < qd; i++ {
		_, off = dnsName(msg, off)
		off += 4
		if off > len(msg) {
			return nil
		}
	}
	var out []dnsRR
	for i := 0; i < rrs && off < len(msg); i++ {
		name, o := dnsName(msg, off)
		if o+10 > len(msg) {
			break
		}
		t := int(binary.BigEndian.Uint16(msg[o:]))
		rdl := int(binary.BigEndian.Uint16(msg[o+8:]))
		rd := o + 10
		if rd+rdl > len(msg) {
			break
		}
		rr := dnsRR{Name: name, Type: t, Data: msg[rd : rd+rdl]}
		switch t {
		case 1:
			if rdl == 4 {
				rr.IP = netip.AddrFrom4([4]byte(msg[rd : rd+4]))
			}
		case 12: // PTR
			rr.Text, _ = dnsName(msg, rd)
		case 33: // SRV
			if rdl > 6 {
				rr.Text, _ = dnsName(msg, rd+6)
			}
		case 16: // TXT
			for p := rd; p < rd+rdl; {
				l := int(msg[p])
				if p+1+l > rd+rdl {
					break
				}
				rr.TXT = append(rr.TXT, string(msg[p+1:p+1+l]))
				p += 1 + l
			}
		}
		out = append(out, rr)
		off = rd + rdl
	}
	return out
}

// buildQuery makes a one-question DNS query (class IN, unicast-response bit set for mDNS).
func buildQuery(name string, qtype int, unicast bool) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[4:], 1)
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	b = append(b, 0, byte(qtype>>8), byte(qtype))
	cl := uint16(1)
	if unicast {
		cl |= 0x8000
	}
	return append(b, byte(cl>>8), byte(cl))
}
