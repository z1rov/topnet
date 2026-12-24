//go:build linux

package discover

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/socks5"
)

// CommonPorts is the default port list for service discovery. Includes 88
// (Kerberos) alongside 389 (LDAP) even in this default profile, not just
// "-ports quick" - without both, a domain controller found via this list
// alone always fell through to the generic "server" bucket in
// internal/classify (its DC rule needs 88 *and* 389/636 together), since 88
// was previously only in QuickPorts.
var CommonPorts = []int{
	21, 22, 23, 25, 53, 80, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465, 515, 548, 554, 587, 631,
	993, 995, 1433, 1521, 1723, 1883, 3000, 3306, 3389, 5000, 5060, 5432, 5555, 5900, 5985, 5986, 6379,
	8000, 8006, 8008, 8080, 8081, 8443, 8888, 9000, 9100, 9200, 10000, 27017, 62078,
}

var pingPorts = []int{22, 80, 443, 445, 3389, 139, 135, 8080, 53, 3000}

// QuickPorts is a small, high-signal port set for "-ports quick": enough to
// call Windows-vs-Linux/network-gear and spot the most common services
// (web, DB, remote admin) without the full ~49-port sweep. Meant for when
// you just want IP + alive + OS + hostname fast, not a full service
// inventory - still checks a handful of ports (not just 1-2), since some
// hosts hide their real service behind an unusual port and a single port
// is too easy to miss. Includes 88/389 (Kerberos/LDAP) even in this fast
// profile: that pair is what tells a domain controller apart from a plain
// server (see internal/classify), and under -socks5 the nbns phase that
// would otherwise catch this (via its own, independent "domain-controller"
// role tag) doesn't run at all - UDP can't go through a SOCKS5 proxy - so
// this port pair would otherwise be the only way left to spot a DC on a
// pivoted quick scan.
var QuickPorts = []int{22, 80, 88, 389, 443, 445, 3389, 3306, 5985, 8080}

var PortNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind",
	135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps",
	515: "lpd", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp", 993: "imaps", 995: "pop3s",
	1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 3000: "http-alt", 3306: "mysql",
	3389: "rdp", 5000: "upnp/http", 5060: "sip", 5432: "postgres", 5555: "adb", 5900: "vnc",
	5985: "winrm", 5986: "winrm-https", 6379: "redis", 8000: "http-alt", 8006: "proxmox", 8008: "http-alt", 8080: "http-proxy",
	8081: "http-alt", 8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9100: "jetdirect",
	9200: "elasticsearch", 10000: "webmin", 27017: "mongodb", 62078: "iphone-sync",
}

// dial classifies one TCP connect attempt: "open", "closed" (RST: host is alive
// but the port is shut) or "" (no answer / unreachable).
func (e *Env) dial(ip netip.Addr, port int) (net.Conn, string) {
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	if e.Opt.Socks5 != "" {
		return e.dialSocks5(addr)
	}
	d := net.Dialer{Timeout: e.Opt.Timeout}
	c, err := d.DialContext(e.Ctx, "tcp4", addr)
	if err == nil {
		return c, "open"
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return nil, "closed"
	case errors.Is(err, syscall.EMFILE), errors.Is(err, syscall.ENOBUFS), errors.Is(err, syscall.ENFILE):
		e.Th.Slow()
	}
	return nil, ""
}

// dialSocks5 does the same job as dial, but by asking the SOCKS5 proxy at
// e.Opt.Socks5 to CONNECT on our behalf, for scans run through a pivot
// (chisel --reverse, ssh -D, ligolo-ng's socks mode...) where we have no
// direct route to addr at all.
func (e *Env) dialSocks5(addr string) (net.Conn, string) {
	ctx, cancel := context.WithTimeout(e.Ctx, e.Opt.Timeout)
	defer cancel()
	c, err := socks5.Dial(ctx, e.Opt.Socks5, addr)
	if err == nil {
		return c, "open"
	}
	if se, ok := socks5.AsError(err); ok && se.Refused() {
		return nil, "closed"
	}
	return nil, ""
}

// TCPPing checks off-link targets with a handful of TCP connects. A SYN/ACK
// or a RST both prove the host exists even when ICMP is filtered.
//
// Skipped entirely in -socks5 mode: PortScan there already scans every
// target directly and confirms liveness itself off the very same connects
// (see its own doc comment), so running this first would just repeat that
// same work against a smaller, narrower port list before the real scan even
// starts - pure added time (this phase alone was ~6 minutes against a /24
// in practice) for zero extra coverage.
func TCPPing(e *Env) error {
	if e.Opt.Socks5 != "" {
		return nil
	}
	var tg []netip.Addr
	for _, t := range e.Targets {
		if t == e.Self {
			continue
		}
		if !e.OnLink(t) {
			tg = append(tg, t)
		}
	}
	if len(tg) == 0 {
		return nil
	}
	n := len(tg) * len(pingPorts)
	logx.Infof("tcpping: %d off-link targets x %d ports", len(tg), len(pingPorts))
	e.ForEach("tcpping", n, 0, func(i int) {
		ip, port := tg[i%len(tg)], pingPorts[i/len(tg)]
		if e.Inv.ConfirmedIP(ip.String()) && port != pingPorts[0] {
			return // already known alive, skip extra probes
		}
		e.Probe(ip.String(), func() {
			c, st := e.dial(ip, port)
			if c != nil {
				c.Close()
			}
			if st == "" {
				return
			}
			e.Inv.UpdateIP(ip.String(), "", "tcp", func(h *model.Host) {
				if st == "open" {
					h.AddPort(model.Port{Proto: "tcp", Port: port, State: "open"})
				}
			})
		})
	})
	return nil
}

// PortScan does TCP connect() scans (no half-open tricks, no raw packets) of
// confirmed hosts. Order is port-major so consecutive probes hit different hosts.
//
// In -socks5 mode it scans every -targets host directly instead, the same
// way nmap's own "-Pn" handles a SOCKS pivot: ICMP/ARP can't cross a SOCKS5
// stream proxy at all, and TCPPing's own small ping-port list can still miss
// a host that's firewalled down to a single, uncommon service port (seen in
// practice: a host with only :3000 open and everything else silently
// dropped never got a response on any of TCPPing's probes, so it was never
// confirmed alive and PortScan - gated on that confirmation - never even
// tried :3000 against it, despite :3000 being right there in the port
// list). Rather than growing that ping-port list port by port, this phase
// stops gating on a separate liveness check in -socks5 mode: every target
// gets scanned with the real port list, and any response at all (open or a
// TCP RST) is what proves it alive - exactly the list this phase was
// already going to use anyway, so nothing extra is probed to get there.
func PortScan(e *Env) error {
	var hosts []netip.Addr
	if e.Opt.Socks5 != "" {
		for _, t := range e.Targets {
			if t != e.Self {
				hosts = append(hosts, t)
			}
		}
	} else {
		hosts = e.LiveHosts(false)
	}
	ports := e.Opt.Ports
	if len(hosts) == 0 || len(ports) == 0 {
		return nil
	}
	n := len(hosts) * len(ports)
	logx.Infof("ports: %d hosts x %d ports = %d connects", len(hosts), len(ports), n)
	e.ForEach("ports", n, 0, func(i int) {
		ip, port := hosts[i%len(hosts)], ports[i/len(hosts)]
		e.Probe(ip.String(), func() {
			c, st := e.dial(ip, port)
			if c != nil {
				c.Close()
				e.Inv.UpdateIP(ip.String(), "", "tcp", func(h *model.Host) {
					h.AddPort(model.Port{Proto: "tcp", Port: port, State: "open"})
					if n, ok := PortNames[port]; ok {
						h.AddService(n)
					}
				})
				e.Th.Relax()
			} else if st == "closed" {
				e.Inv.UpdateIP(ip.String(), "", "tcp-rst", nil)
			}
		})
	})
	return nil
}

// ---- banners ---------------------------------------------------------------

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>\s*(.*?)\s*</title>`)

// greetingHostRe patterns pull the token that, in each protocol's banner
// format, sits where a locally-configured hostname normally goes:
//   - SMTP/FTP: "220 mail.corp.local ESMTP Postfix" / "220 dmz01.lab FTP server ready"
//   - POP3:     "+OK dmz01.lab.local POP3 server ready"
//   - IMAP:     "* OK dmz01.lab.local IMAP4rev1 Service Ready" (an optional
//     "[CAPABILITY ...]" block, when present, is stripped first)
//
// All four are near-universally filled in by whoever configured that
// specific daemon, unlike a Samba computer name, which is just whatever got
// typed into smb.conf and can be generic/wrong (e.g. "ubuntu"). Postfix,
// Exim, Sendmail, pure-ftpd/proftpd, Dovecot and Cyrus all follow one of
// these greeting shapes when they bother to include a hostname at all.
var (
	greetingRe220  = regexp.MustCompile(`^220[\s-]+([A-Za-z0-9][A-Za-z0-9.\-]*)`)
	greetingRePOP  = regexp.MustCompile(`^\+OK[\s-]+([A-Za-z0-9][A-Za-z0-9.\-]*)`)
	greetingReIMAP = regexp.MustCompile(`^\*\s*OK[\s-]+([A-Za-z0-9][A-Za-z0-9.\-]*)`)
	imapCapBracket = regexp.MustCompile(`^\[[^\]]*\]\s*`)
)

// greetingNonHostTokens are words that sometimes appear right where a
// hostname would go instead of a real one - minimal/anonymized greetings
// ("220 ESMTP service ready"), or the daemon's own product name, which a
// banner line can lead with instead of a hostname ("220 ProFTPD ready" /
// "+OK Dovecot ready"). Skip these rather than treating them as a hostname.
var greetingNonHostTokens = map[string]bool{
	"esmtp": true, "smtp": true, "mail": true, "ready": true, "service": true,
	"welcome": true, "simple": true, "server": true, "ftp": true,
	"capability": true, "starttls": true, "imap4rev1": true, "imap4rev2": true,
	"proftpd": true, "vsftpd": true, "pureftpd": true, "pure-ftpd": true,
	"filezilla": true, "ftpd": true, "wu-ftpd": true,
	"dovecot": true, "cyrus": true, "courier": true, "popd": true,
}

// greetingHost extracts a candidate hostname from a protocol greeting line
// for the given port, trying the pattern that matches that protocol's
// banner shape, and discards it if it looks like a product name, an IP, or
// a pure version string rather than an admin-assigned hostname.
func greetingHost(port int, line string) string {
	line = strings.TrimSpace(line)
	var m []string
	switch port {
	case 21, 25:
		m = greetingRe220.FindStringSubmatch(line)
	case 110:
		m = greetingRePOP.FindStringSubmatch(line)
	case 143:
		m = greetingReIMAP.FindStringSubmatch(imapCapBracket.ReplaceAllString(line, ""))
	default:
		return ""
	}
	if m == nil {
		return ""
	}
	tok := strings.Trim(m[1], ".")
	if tok == "" || greetingNonHostTokens[strings.ToLower(tok)] {
		return ""
	}
	if ip, err := netip.ParseAddr(tok); err == nil {
		_ = ip
		return "" // an IP isn't a hostname
	}
	if !strings.ContainsAny(tok, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return "" // pure digits/punctuation, e.g. a version string
	}
	return tok
}

// genericLinuxNames are Samba/NetBIOS computer names that are really just
// the OS's own default/codename rather than an admin-chosen hostname (a
// stock Samba install often reports exactly this). When one of these is
// all we have for a Linux/Unix host, a later, more specific source (like
// an SMTP greeting) is allowed to replace it - see Banners() below.
var genericLinuxNames = map[string]bool{
	"ubuntu": true, "debian": true, "centos": true, "rhel": true, "fedora": true,
	"kali": true, "raspbian": true, "suse": true, "opensuse": true, "alpine": true,
	"arch": true, "archlinux": true, "localhost": true, "localhost.localdomain": true,
	"linux": true, "unix": true,
}

var bannerPorts = map[int]string{
	21: "raw", 22: "raw", 23: "telnet", 25: "raw", 110: "raw", 143: "raw",
	80: "http", 3000: "http", 5000: "http", 8000: "http", 8008: "http", 8080: "http", 8081: "http", 8888: "http", 9000: "http", 10000: "http",
	443: "tls", 8443: "tls", 8006: "tls", 993: "tls", 995: "tls", 465: "tls",
}

// Banners grabs service banners / HTTP titles / TLS certificate names from
// open ports found by PortScan.
func Banners(e *Env) error {
	type job struct {
		ip   netip.Addr
		port int
		kind string
	}
	var jobs []job
	snap := e.Inv.Snapshot()
	for _, h := range snap.Hosts {
		ip, err := netip.ParseAddr(h.PrimaryIP())
		if err != nil || h.Self {
			continue
		}
		if len(e.TargetSet) > 0 && !e.TargetSet[ip] {
			continue
		}
		for _, p := range h.Ports {
			if k, ok := bannerPorts[p.Port]; ok && p.State == "open" && p.Banner == "" {
				jobs = append(jobs, job{ip, p.Port, k})
			}
		}
	}
	sort.Slice(jobs, func(i, j int) bool { return jobs[i].port < jobs[j].port })
	if len(jobs) == 0 {
		return nil
	}
	logx.Infof("banners: %d services", len(jobs))
	e.ForEach("banners", len(jobs), 0, func(i int) {
		j := jobs[i]
		e.Probe(j.ip.String(), func() {
			b, names := e.grab(j.ip, j.port, j.kind)
			if b == "" && len(names) == 0 {
				return
			}
			e.Inv.UpdateIP(j.ip.String(), "", "", func(h *model.Host) {
				h.AddPort(model.Port{Proto: "tcp", Port: j.port, State: "open", Banner: b})
				switch {
				case len(h.Names) == 0:
					for _, n := range names {
						h.AddName(n)
					}
				case len(names) > 0 && genericLinuxNames[strings.ToLower(h.Names[0])]:
					// The only name we have so far is a generic OS
					// codename (typically a stock Samba computer name,
					// e.g. "ubuntu") rather than this specific box's real
					// hostname - a banner-sourced name like an SMTP
					// greeting is more specific, so let it take over.
					h.Names = nil
					for _, n := range names {
						h.AddName(n)
					}
				}
				hintOS(h, b)
			})
		})
	})
	return nil
}

func hintOS(h *model.Host, banner string) {
	l := strings.ToLower(banner)
	set := func(os, detail string) {
		if h.OSDetail == "" || strings.HasPrefix(h.OSDetail, "dhcp-vendor") {
			h.OSDetail = detail
		}
		if h.OS == "" {
			h.OS = os
		}
	}
	switch {
	case strings.Contains(l, "ubuntu"):
		set("linux", "Ubuntu")
	case strings.Contains(l, "debian"), strings.Contains(l, "raspbian"):
		set("linux", "Debian")
	case strings.Contains(l, "centos"), strings.Contains(l, "red hat"), strings.Contains(l, "rhel"):
		set("linux", "RHEL/CentOS")
	case strings.Contains(l, "freebsd"):
		set("linux", "FreeBSD")
	case strings.Contains(l, "microsoft-iis"), strings.Contains(l, "openssh_for_windows"), strings.Contains(l, "microsoft ftp"):
		set("windows", "Windows")
	case strings.Contains(l, "routeros"), strings.Contains(l, "mikrotik"):
		set("network", "MikroTik RouterOS")
	case strings.Contains(l, "dropbear"), strings.Contains(l, "busybox"), strings.Contains(l, "lighttpd"), strings.Contains(l, "mini_httpd"), strings.Contains(l, "goahead"):
		set("embedded", "embedded Linux")
	}
}

func readSome(c net.Conn, max int, d time.Duration) string {
	c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, max)
	n, _ := io.ReadAtLeast(c, buf, 1)
	return string(buf[:n])
}

func httpInfo(c net.Conn, host string, d time.Duration) string {
	c.SetWriteDeadline(time.Now().Add(d))
	fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: topnet\r\nConnection: close\r\n\r\n", host)
	resp := readSome(c, 6000, d)
	if resp == "" {
		return ""
	}
	var server string
	for _, l := range strings.Split(resp, "\r\n") {
		if len(l) > 7 && strings.EqualFold(l[:7], "server:") {
			server = strings.TrimSpace(l[7:])
		}
		if l == "" {
			break
		}
	}
	title := ""
	if m := titleRe.FindStringSubmatch(resp); m != nil {
		title = strings.Join(strings.Fields(m[1]), " ")
	}
	parts := []string{}
	if server != "" {
		parts = append(parts, server)
	}
	if title != "" {
		parts = append(parts, "title: "+title)
	}
	return clip(strings.Join(parts, " | "), 100)
}

func (e *Env) grab(ip netip.Addr, port int, kind string) (string, []string) {
	c, st := e.dial(ip, port)
	if st != "open" {
		return "", nil
	}
	defer c.Close()
	d := e.Opt.Timeout
	switch kind {
	case "raw":
		line := clip(strings.SplitN(readSome(c, 256, d), "\n", 2)[0], 100)
		var names []string
		// Try every protocol-appropriate greeting format for this port; if
		// one yields a usable hostname, keep it - a daemon that doesn't
		// bother to include one (e.g. "220 (vsFTPd 3.0.3)") just falls
		// through with no names, and some other banner/source gets a turn.
		if h := greetingHost(port, line); h != "" {
			names = append(names, h)
		}
		return line, names
	case "telnet":
		return "telnet", nil
	case "http":
		return httpInfo(c, ip.String(), d), nil
	case "tls":
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true, ServerName: ""})
		ctx, cancel := context.WithTimeout(e.Ctx, d*2)
		defer cancel()
		if err := tc.HandshakeContext(ctx); err != nil {
			return "", nil
		}
		st := tc.ConnectionState()
		var names []string
		b := "TLS"
		if len(st.PeerCertificates) > 0 {
			cert := st.PeerCertificates[0]
			if cn := cert.Subject.CommonName; cn != "" {
				b += " CN=" + cn
				names = append(names, cn)
			}
			if len(cert.DNSNames) > 0 {
				names = append(names, cert.DNSNames[0])
			}
			if o := cert.Issuer.CommonName; o != "" {
				b += " issuer=" + o
			}
		}
		if port != 993 && port != 995 && port != 465 {
			if h := httpInfo(tc, ip.String(), d); h != "" {
				b += " | " + h
			}
		}
		var clean []string
		for _, n := range names {
			if !strings.HasPrefix(n, "*") && !strings.ContainsAny(n, " /") && len(n) < 64 {
				clean = append(clean, n)
			}
		}
		return clip(b, 160), clean
	}
	return "", nil
}
