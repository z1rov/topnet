//go:build linux

package discover

import (
	"bytes"
	"net/netip"
	"strings"

	"topnet/internal/model"
	"topnet/internal/netutil"
)

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// ingestMDNS learns names, services and device models from an mDNS/DNS-SD packet
// sent by src (which is the machine that owns the answers).
func ingestMDNS(inv *model.Inventory, src netip.Addr, payload []byte) {
	rrs := parseDNS(payload)
	if len(rrs) == 0 || !netutil.Usable(src) || !netutil.IsPrivate(src) {
		return
	}
	var svcs []string
	var instance string
	var models []string
	for _, rr := range rrs {
		switch rr.Type {
		case 1:
			if rr.IP.IsValid() && netutil.IsPrivate(rr.IP) && netutil.Usable(rr.IP) {
				name := strings.TrimSuffix(strings.TrimSuffix(rr.Name, "."), ".local")
				inv.UpdateIP(rr.IP.String(), "", "mdns", func(h *model.Host) { h.AddName(name) })
			}
		case 12:
			name := strings.TrimSuffix(rr.Name, ".local")
			target := strings.TrimSuffix(rr.Text, ".local")
			if rr.Name == "_services._dns-sd._udp.local" {
				if i := strings.Index(target, "."); i > 0 {
					svcs = append(svcs, target)
				}
				continue
			}
			if strings.HasPrefix(name, "_") {
				svcs = append(svcs, name)
				if i := strings.Index(target, "._"); i > 0 && instance == "" {
					instance = target[:i]
				}
			}
		case 16:
			for _, t := range rr.TXT {
				for _, k := range []string{"model=", "md=", "ty=", "am=", "rpMd="} {
					if strings.HasPrefix(t, k) {
						models = append(models, clip(t, 60))
					}
				}
			}
		}
	}
	inv.UpdateIP(src.String(), "", "mdns", func(h *model.Host) {
		for _, s := range svcs {
			h.AddService("mdns:" + s)
		}
		if instance != "" && len(h.Names) == 0 {
			h.AddName(clip(instance, 40))
		}
		if len(models) > 0 && h.OSDetail == "" {
			h.OSDetail = models[0]
		}
	})
}

// ingestSSDP learns UPnP server strings and device kinds.
func ingestSSDP(inv *model.Inventory, src netip.Addr, mac string, payload []byte) {
	if !netutil.Usable(src) || !netutil.IsPrivate(src) {
		return
	}
	var server string
	var kinds []string
	for _, line := range strings.Split(string(payload), "\r\n") {
		i := strings.IndexByte(line, ':')
		if i < 0 {
			continue
		}
		k, v := strings.ToUpper(strings.TrimSpace(line[:i])), strings.TrimSpace(line[i+1:])
		switch k {
		case "SERVER":
			server = v
		case "ST", "NT", "USN":
			if j := strings.Index(v, "device:"); j >= 0 {
				rest := v[j+7:]
				if m := strings.IndexByte(rest, ':'); m > 0 {
					kinds = append(kinds, rest[:m])
				}
			}
		}
	}
	if server == "" && len(kinds) == 0 {
		return
	}
	inv.UpdateIP(src.String(), mac, "ssdp", func(h *model.Host) {
		if server != "" && h.OSDetail == "" {
			h.OSDetail = clip(server, 80)
		}
		for _, k := range kinds {
			h.AddService("upnp:" + clip(k, 30))
		}
	})
}

// ingestDHCP learns hostname, vendor class and lease from DHCP client/server packets.
func ingestDHCP(inv *model.Inventory, srcIP netip.Addr, p []byte) {
	if len(p) < 241 || !bytes.Equal(p[236:240], []byte{0x63, 0x82, 0x53, 0x63}) {
		return
	}
	op := p[0]
	hlen := int(p[2])
	if hlen < 6 || hlen > 16 {
		return
	}
	mac := macStr(p[28:34])
	ciaddr := netip.AddrFrom4([4]byte(p[12:16]))
	yiaddr := netip.AddrFrom4([4]byte(p[16:20]))
	var mt byte
	var host, vendor string
	var req netip.Addr
	for o := 240; o+1 < len(p); {
		c := p[o]
		if c == 255 {
			break
		}
		if c == 0 {
			o++
			continue
		}
		l := int(p[o+1])
		if o+2+l > len(p) {
			break
		}
		v := p[o+2 : o+2+l]
		switch c {
		case 53:
			if l == 1 {
				mt = v[0]
			}
		case 12:
			host = clip(string(v), 63)
		case 60:
			vendor = clip(string(v), 60)
		case 50:
			if l == 4 {
				req = netip.AddrFrom4([4]byte(v))
			}
		}
		o += 2 + l
	}
	osGuess := ""
	lv := strings.ToLower(vendor)
	switch {
	case strings.HasPrefix(lv, "msft"):
		osGuess = "windows"
	case strings.HasPrefix(lv, "android"):
		osGuess = "android"
	case strings.HasPrefix(lv, "dhcpcd"), strings.HasPrefix(lv, "udhcp"):
		osGuess = "linux"
	}
	switch op {
	case 1: // client -> server
		ip := ciaddr
		if !netutil.Usable(ip) {
			ip = req
		}
		if !netutil.Usable(ip) || !netutil.IsPrivate(ip) {
			return
		}
		inv.UpdateIP(ip.String(), mac, "passive:dhcp", func(h *model.Host) {
			h.AddName(host)
			if osGuess != "" && h.OS == "" {
				h.OS = osGuess
			}
			if vendor != "" && h.OSDetail == "" {
				h.OSDetail = "dhcp-vendor: " + vendor
			}
		})
	case 2: // server -> client
		if netutil.Usable(srcIP) && netutil.IsPrivate(srcIP) {
			inv.UpdateIP(srcIP.String(), "", "passive:dhcp", func(h *model.Host) { h.AddService("dhcp-server") })
		}
		if mt == 5 && netutil.Usable(yiaddr) && netutil.IsPrivate(yiaddr) {
			inv.UpdateIP(yiaddr.String(), mac, "dhcp-lease", nil)
		}
	}
}
