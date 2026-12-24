// Package classify turns raw observations (TTL, ports, banners, vendor, SNMP,
// LLDP capabilities, mDNS services) into an OS family and a device type.
// It is a heuristic: every decision is explainable by the evidence stored on
// the host, and an admin can override it with Host.Label / Host.Locked.
package classify

import (
	"strings"

	"topnet/internal/model"
	"topnet/internal/oui"
)

func has(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// Apply fills Vendor, OS and Type of h (unless h.Locked).
func Apply(h *model.Host) {
	if h.Vendor == "" && h.MAC != "" {
		h.Vendor = oui.Lookup(h.MAC)
	}
	if h.Locked {
		return
	}
	vendor := strings.ToLower(h.Vendor)
	var sb strings.Builder
	sb.WriteString(strings.ToLower(h.SysDescr + " " + h.SysName + " " + h.OSDetail + " "))
	for _, n := range h.Names {
		sb.WriteString(strings.ToLower(n) + " ")
	}
	for _, p := range h.Ports {
		sb.WriteString(strings.ToLower(p.Banner) + " ")
	}
	for _, s := range h.Services {
		sb.WriteString(strings.ToLower(s) + " ")
	}
	blob := sb.String()
	open := func(p int) bool { return h.HasOpen("tcp", p) }
	nOpen := 0
	for _, p := range h.Ports {
		if p.State == "open" {
			nOpen++
		}
	}

	// ---- OS family ----
	os := h.OS
	if os == "" || os == "unknown" {
		switch {
		case has(blob, "windows", "microsoft-iis") || open(3389) || open(445) && open(135) || open(5985) || open(5986):
			os = "windows"
		case has(blob, "ios", "iphone") && (open(62078) || has(vendor, "apple")):
			os = "ios"
		case has(vendor, "apple") && (open(548) || open(22) || open(5900)):
			os = "macos"
		case has(blob, "linux", "ubuntu", "debian", "centos", "raspbian"):
			os = "linux"
		case has(blob, "routeros", "cisco ios", "junos", "fortios", "pfsense", "opnsense", "vyos", "edgeos"):
			os = "network"
		case h.Domain != "" && !open(22):
			// An AD/Windows domain name came back over SMB or WinRM's NTLM
			// handshake (smbname.go) and nothing stronger above said
			// otherwise - with -ports quick (no 135, so the open(445) &&
			// open(135) case above never fires) this is often the only
			// signal a plain Windows member server gives at all, especially
			// through -socks5 where there's no ICMP TTL either. A Samba
			// Linux box answering for the same domain is the risk this
			// guards against, but one almost always also has SSH open,
			// which the "linux" banner case above needs anyway to name it -
			// bare domain presence with SSH closed is the common case for
			// an actual Windows box, not a Samba share server.
			os = "windows"
		case h.TTL > 128:
			os = "network"
		case h.TTL > 64:
			os = "windows"
		case h.TTL > 0:
			os = "unix"
		default:
			os = "unknown"
		}
	}
	h.OS = os

	// ---- device type (first match wins) ----
	t := ""
	switch {
	case h.Self:
		t = "pc"
	case has(blob, "fortigate", "fortios", "pfsense", "opnsense", "palo alto", "sonicwall", "sophos", "watchguard", "firewall", "checkpoint"):
		t = "firewall"
	case has(blob, "access point", "wlan", "unifi ap", "uap-", "capsman", "lldp-cap:wlan-ap"):
		t = "ap"
	case has(blob, "laserjet", "officejet", "jetdirect", "printer", "mfp", "mdns:_ipp", "mdns:_printer", "mdns:_pdl", "lpd", "ricoh", "kyocera", "lexmark") ||
		open(9100) || open(515) || open(631):
		t = "printer"
	case has(blob, "hikvision", "dahua", "camera", "ipcam", "rtsp", "reolink") || open(554) && !open(445) && !open(3389):
		t = "camera"
	case has(blob, "lldp-cap:phone", "yealink", "polycom", "grandstream", "cisco ip phone") || open(5060) && !open(445):
		t = "phone"
	case h.OS == "ios" || open(62078) || open(5555) || has(blob, "android"):
		t = "phone"
	case has(blob, "switch", "procurve", "catalyst", "stp-bridge", "bridge-fdb", "cdp-cap:bridge", "lldp-cap:bridge"):
		t = "switch"
	case has(blob, "routeros", "mikrotik", "edgerouter", "vyos", "cisco ios", "junos", "router", "lldp-cap:router", "cdp-cap:router", "upnp:internetgatewaydevice", "traceroute-hop"):
		t = "router"
	case h.Gateway:
		t = "router"
	case has(vendor, "vmware", "qemu", "virtualbox", "hyper-v", "xen"):
		t = "vm"
	case open(88) && (open(389) || open(636)) || has(blob, "domain-controller"):
		// Kerberos (88) + LDAP/LDAPS (389/636) together is the classic
		// Active Directory Domain Controller fingerprint - the same pair
		// nmap/BloodHound-style enumeration keys off of. The NBNS phase
		// (suffix 0x1c) also tags this directly via AddService("domain-
		// controller") independent of which ports got scanned, which
		// matters with -ports quick: that profile doesn't include 88/389,
		// so without this OR, a DC found only through NBNS would fall
		// through to the generic "server" bucket below instead of here.
		// Checked ahead of that bucket (which would otherwise also match
		// on 389 alone) so a real DC gets its own type/icon.
		t = "dc"
	case has(blob, "synology", "qnap", "domain-controller", "proxmox", "esxi", "mdns:_smb", "smb-server") || open(8006) || open(1433) || open(3306) || open(5432) || open(389) || open(27017) || open(9200) || open(6379):
		t = "server"
	case has(blob, "mdns:_googlecast", "mdns:_hap", "mdns:_spotify", "mdns:_airplay", "upnp:mediarenderer", "upnp:basic", "mqtt") || open(1883) ||
		has(vendor, "espressif", "tuya", "shelly", "sonos", "raspberry", "amazon", "roku", "nest"):
		t = "iot"
	case has(vendor, "cisco", "juniper", "ubiquiti", "mikrotik", "tp-link", "netgear", "d-link", "aruba", "huawei", "zyxel", "ruijie", "extreme", "brocade"):
		t = "network"
	case has(vendor, "brother", "epson", "canon", "xerox", "konica", "zebra", "sharp"):
		t = "printer"
	case has(vendor, "axis", "hikvision", "dahua", "foscam", "reolink"):
		t = "camera"
	case has(vendor, "samsung", "xiaomi", "oneplus", "oppo", "vivo", "motorola", "realme") || h.Vendor == "Randomized MAC" && nOpen == 0:
		t = "phone"
	case h.OS == "windows":
		if open(1433) || open(389) || open(88) || h.HasService("domain-controller") || has(blob, "windows server") {
			t = "server"
		} else {
			t = "pc"
		}
	case h.OS == "macos":
		t = "pc"
	case h.OS == "linux" || h.OS == "unix" || h.OS == "embedded":
		// Same shape as the windows case above: a known OS with no stronger
		// role signal is a plain "pc" (which draws as the unix icon), never
		// "unknown" - "unknown" is for when the OS itself is unknown too,
		// not for "linux, but doing what exactly". A linux host answered by
		// hand via -ask-os falls right here when it has no web/ssh port
		// open, and IconKind("unknown", "linux") draws a bare "?" with no
		// OS shown at all - the answer looked like it did nothing.
		switch {
		case open(80) || open(443) || open(22):
			t = "server"
		default:
			t = "pc"
		}
	case h.OS == "network":
		t = "network"
	}
	if t == "" {
		t = "unknown"
	}
	h.Type = t
}
