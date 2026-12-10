// Package netutil has the small helpers shared by all discovery methods:
// target parsing, interface/route/ARP-cache reading (Linux /proc) and
// address classification.
package netutil

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"strings"
)

// ParseTargets expands a comma separated list of CIDRs, single IPs, ranges
// ("10.0.0.5-10.0.0.40" or "10.0.0.5-40") and "@file" references.
func ParseTargets(spec string) ([]netip.Addr, error) {
	var out []netip.Addr
	seen := map[netip.Addr]bool{}
	add := func(a netip.Addr) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		switch {
		case strings.HasPrefix(part, "@"):
			f, err := os.Open(part[1:])
			if err != nil {
				return nil, err
			}
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				l := strings.TrimSpace(sc.Text())
				if l == "" || l[0] == '#' {
					continue
				}
				sub, err := ParseTargets(l)
				if err != nil {
					f.Close()
					return nil, err
				}
				for _, a := range sub {
					add(a)
				}
			}
			f.Close()
		case strings.Contains(part, "/"):
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("bad CIDR %q: %w", part, err)
			}
			for _, a := range PrefixHosts(p.Masked()) {
				add(a)
			}
		case strings.Contains(part, "-"):
			i := strings.IndexByte(part, '-')
			lo, err := netip.ParseAddr(part[:i])
			if err != nil {
				return nil, fmt.Errorf("bad range %q", part)
			}
			hiS := part[i+1:]
			hi, err := netip.ParseAddr(hiS)
			if err != nil { // "10.0.0.5-40"
				b := lo.As4()
				var last int
				if _, e := fmt.Sscanf(hiS, "%d", &last); e != nil || last < 0 || last > 255 {
					return nil, fmt.Errorf("bad range %q", part)
				}
				b[3] = byte(last)
				hi = netip.AddrFrom4(b)
			}
			if hi.Less(lo) {
				return nil, fmt.Errorf("bad range %q (end < start)", part)
			}
			for a := lo; a.Compare(hi) <= 0 && a.IsValid(); a = a.Next() {
				add(a)
				if len(out) > 1<<20 {
					return nil, fmt.Errorf("range %q too large", part)
				}
			}
		default:
			a, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("bad target %q", part)
			}
			add(a)
		}
	}
	return out, nil
}

// PrefixHosts lists usable host addresses of an IPv4 prefix (no network/broadcast
// for prefixes shorter than /31).
func PrefixHosts(p netip.Prefix) []netip.Addr {
	var out []netip.Addr
	if !p.Addr().Is4() {
		return nil
	}
	bits := p.Bits()
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		out = append(out, a)
		if !a.Next().IsValid() {
			break
		}
	}
	if bits < 31 && len(out) > 2 {
		out = out[1 : len(out)-1]
	}
	return out
}

// Shuffle randomises target order so consecutive probes never hit neighbours.
func Shuffle(a []netip.Addr) {
	rand.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] })
}

// IsPrivate is true for RFC1918, CGNAT, link-local and ULA space.
func IsPrivate(a netip.Addr) bool {
	if a.Is4() {
		return a.IsPrivate() || a.IsLinkLocalUnicast() || inCGNAT(a)
	}
	return a.IsPrivate() || a.IsLinkLocalUnicast()
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func inCGNAT(a netip.Addr) bool { return cgnat.Contains(a) }

// Usable is true for a unicast address that can be a host (not 0/8, multicast, broadcast, loopback).
func Usable(a netip.Addr) bool {
	return a.IsValid() && a.Is4() && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback() &&
		a != netip.AddrFrom4([4]byte{255, 255, 255, 255})
}

// LocalNets returns the IPv4 prefixes configured on an interface and the first address.
func LocalNets(ifi *net.Interface) ([]netip.Prefix, netip.Addr) {
	var nets []netip.Prefix
	var first netip.Addr
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip4 := ipn.IP.To4()
		if ip4 == nil {
			continue
		}
		ones, _ := ipn.Mask.Size()
		ad := netip.AddrFrom4([4]byte(ip4))
		nets = append(nets, netip.PrefixFrom(ad, ones))
		if !first.IsValid() {
			first = ad
		}
	}
	return nets, first
}

// Route is one line of /proc/net/route.
type Route struct {
	Iface   string
	Dest    netip.Prefix
	Gateway netip.Addr
	Metric  int
}

func hexIP(s string) (netip.Addr, bool) {
	var v uint32
	if _, err := fmt.Sscanf(s, "%X", &v); err != nil {
		return netip.Addr{}, false
	}
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return netip.AddrFrom4(b), true
}

// Routes parses /proc/net/route (IPv4).
func Routes() []Route {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Route
	sc := bufio.NewScanner(f)
	sc.Scan() // header
	for sc.Scan() {
		c := strings.Fields(sc.Text())
		if len(c) < 8 {
			continue
		}
		dst, ok1 := hexIP(c[1])
		gw, ok2 := hexIP(c[2])
		mask, ok3 := hexIP(c[7])
		if !ok1 || !ok2 || !ok3 {
			continue
		}
		var flags, metric int
		fmt.Sscanf(c[3], "%X", &flags)
		fmt.Sscanf(c[6], "%d", &metric)
		ones, _ := net.IPMask(mask.AsSlice()).Size()
		r := Route{Iface: c[0], Dest: netip.PrefixFrom(dst, ones), Metric: metric}
		if flags&0x2 != 0 { // RTF_GATEWAY
			r.Gateway = gw
		}
		out = append(out, r)
	}
	return out
}

// DefaultRoute returns the default gateway and its interface name.
func DefaultRoute() (netip.Addr, string) {
	best := -1
	var gw netip.Addr
	var dev string
	for _, r := range Routes() {
		if r.Dest.Bits() == 0 && r.Gateway.IsValid() && (best < 0 || r.Metric < best) {
			best, gw, dev = r.Metric, r.Gateway, r.Iface
		}
	}
	return gw, dev
}

// PickInterface returns the named interface or, when name is empty, the one
// that owns the default route (falling back to the first UP, non-loopback one).
func PickInterface(name string) (*net.Interface, error) {
	if name != "" {
		return net.InterfaceByName(name)
	}
	if _, dev := DefaultRoute(); dev != "" {
		if ifi, err := net.InterfaceByName(dev); err == nil {
			return ifi, nil
		}
	}
	all, _ := net.Interfaces()
	for i := range all {
		if all[i].Flags&net.FlagUp != 0 && all[i].Flags&net.FlagLoopback == 0 {
			if n, _ := LocalNets(&all[i]); len(n) > 0 {
				return &all[i], nil
			}
		}
	}
	return nil, fmt.Errorf("no usable network interface found")
}

// ARPEntry is a completed row of /proc/net/arp.
type ARPEntry struct {
	IP    netip.Addr
	MAC   string
	Iface string
}

// ARPCache reads the kernel neighbour table (hosts this machine already talked to).
func ARPCache() []ARPEntry {
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []ARPEntry
	sc := bufio.NewScanner(f)
	sc.Scan()
	for sc.Scan() {
		c := strings.Fields(sc.Text())
		if len(c) < 6 || c[2] != "0x2" { // 0x2 = complete
			continue
		}
		ip, err := netip.ParseAddr(c[0])
		if err != nil || c[3] == "00:00:00:00:00:00" {
			continue
		}
		out = append(out, ARPEntry{IP: ip, MAC: c[3], Iface: c[5]})
	}
	return out
}

// InAny reports whether ip is in any of the prefixes.
func InAny(ps []netip.Prefix, ip netip.Addr) bool {
	for _, p := range ps {
		if p.Masked().Contains(ip) {
			return true
		}
	}
	return false
}
