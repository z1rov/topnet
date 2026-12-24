// Package scan orchestrates the discovery phases: level selection, politeness
// profile, checkpointing (resume after Ctrl-C), classification and output.
package scan

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"topnet/internal/classify"
	"topnet/internal/discover"
	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/netutil"
	"topnet/internal/ratelimit"
)

// Config is the full scan configuration.
type Config struct {
	Iface       string
	Targets     string
	Profile     string
	PPS         float64
	Workers     int
	Level       int
	Only, Skip  []string
	PassiveTime time.Duration
	Ports       []int
	Communities []string
	DNSServer   string
	DNSSweep    bool
	TraceTo     []netip.Addr
	OutDir      string
	Title       string
	Resume      bool
	MaxHosts    int
	Promisc     bool
	// Socks5 ("host:port"), when set, pivots tcpping/ports/banners through
	// that SOCKS5 proxy and force-skips every phase that cannot be tunnelled
	// this way (arp, icmp, mdns, ssdp, nbns, snmp, trace, dnsptr - all L2/L3
	// or UDP; a SOCKS5 proxy only relays TCP byte streams).
	Socks5        string
	Socks5Timeout time.Duration // per-probe timeout through the proxy (default 5s)
	Socks5Workers int           // worker cap through the proxy (default 4)
	// SelfIP, when set, overrides the auto-detected "YOU" address shown in
	// the -socks5 pivot-chain breadcrumb. Auto-detection just reads the
	// local interface holding the default route, which is wrong whenever
	// the SOCKS5 proxy is a local port fed by a reverse tunnel (chisel
	// --reverse, ligolo) - the box on the far end never sees that
	// interface at all, it sees whatever address you're reachable at
	// through the tunnel (e.g. your VPN/tun IP). Only you know that, so
	// topnet doesn't guess: pass -self-ip to label the breadcrumb correctly.
	SelfIP string
	// PivotHostNearIP/PivotHostFarIP describe the dual-homed box in the
	// middle of a reverse-tunnel pivot (the already-compromised host that
	// dialled *out* to your chisel/ligolo server) so the pivot-chain diagram
	// can draw it as a real hop instead of collapsing "how you got in" into
	// just the local proxy address. You give the IPs; cmd/topnet then
	// auto-matches FarIP against the scan's own results to name it and
	// point the diagram at it - topnet has no way to discover these
	// addresses on its own, it only ever talks to a local SOCKS5 port.
	PivotHostNearIP string // its address reachable from your side (VPN/attacker network)
	PivotHostFarIP  string // its address on the target's internal network

	// AssumeAlive skips every liveness/discovery phase and treats every
	// -targets host as already confirmed, for when that's already known
	// from elsewhere (another scanner, a previous engagement) and the only
	// thing left to do is find out what each one actually is.
	AssumeAlive bool
	// AskUnknownOS prompts on the terminal for any confirmed host classify
	// still can't call Windows or Linux, instead of leaving it unknown.
	AskUnknownOS bool

	ProfileExplicit bool
}

// discoveryPhases are every phase whose only job is "does this host exist
// at all" - the ones -assume-alive has no use for, since it already knows
// the answer for every -targets host. Built from the phases this binary
// actually has (not a separate hardcoded list) so a future phase isn't
// silently left out of -assume-alive's skip list just because this slice
// wasn't updated alongside it.
func discoveryPhases() []string {
	keep := map[string]bool{"local": true, "ports": true, "smbname": true, "banners": true}
	var out []string
	for _, p := range phases() {
		if !keep[p.name] {
			out = append(out, p.name)
		}
	}
	return out
}

// socksIncompatible are phases that need raw L2/L3 sockets or UDP and simply
// cannot be carried over a SOCKS5 stream proxy, no matter the profile/level.
var socksIncompatible = []string{"arp", "icmp", "mdns", "ssdp", "nbns", "snmp", "trace", "dnsptr"}

type phase struct {
	name  string
	level int
	desc  string
	fn    func(*discover.Env) error
}

// Phases lists every phase in execution order.
func phases() []phase {
	return []phase{
		{"local", 1, "this host, routes, kernel ARP cache", discover.Local},
		{"arp", 2, "ARP sweep of the local subnet (works through host firewalls)", discover.ARPSweep},
		{"icmp", 2, "ICMP echo (TTL -> OS family)", discover.ICMPSweep},
		{"mdns", 2, "mDNS / DNS-SD multicast query", discover.MDNS},
		{"ssdp", 2, "UPnP / SSDP multicast query", discover.SSDP},
		{"tcpping", 3, "TCP connect ping for routed (off-link) targets", discover.TCPPing},
		{"dnsptr", 2, "reverse DNS names", discover.DNSPTR},
		{"ports", 3, "TCP connect scan of live hosts", discover.PortScan},
		{"smbname", 3, "Windows computer/domain name via SMB2+NTLM, falling back to WinRM when 445 is closed (works through -socks5, unlike nbns)", discover.SMBName},
		{"nbns", 3, "NetBIOS name table of Windows-like hosts", discover.NBNS},
		{"banners", 3, "SSH/HTTP/TLS banners and certificate names", discover.Banners},
		{"snmp", 4, "SNMP v2c: sysDescr, ARP, bridge FDB, LLDP tables", discover.SNMP},
		{"trace", 4, "traceroute to remote subnets (routers in between)", discover.Trace},
	}
}

// PhaseNames returns "name (level): description" lines for -h output.
func PhaseNames() []string {
	var out []string
	for _, p := range phases() {
		out = append(out, fmt.Sprintf("%-8s level %d  %s", p.name, p.level, p.desc))
	}
	return out
}

type state struct {
	Snapshot *model.Snapshot `json:"snapshot"`
	Done     []string        `json:"done"`
	// NetsDone is the set of -targets networks the phases in Done actually
	// ran against - kept separate from Snapshot.Meta.Networks, which also
	// accumulates networks recorded for other reasons (e.g. a pivot fanning
	// out to a subnet from an earlier run) and so can't be trusted to mean
	// "a phase already scanned this".
	NetsDone []string       `json:"nets_done,omitempty"`
	Progress map[string]int `json:"progress"`
	Updated  time.Time      `json:"updated"`
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

func unionStrs(a, b []string) []string {
	out := append([]string{}, a...)
	for _, v := range b {
		if !contains(out, v) {
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return out
}

// recordPivot finds-or-creates the model.Pivot entry for this exact
// proxy/near/far combo in inv.Meta.Pivots and adds this run's target
// networks to it, so a later -resume run reusing the same -socks5 pivot to
// scan a different subnet it can already reach - no second tunnel needed -
// shows up as one pivot fanning out to every subnet it was ever used for,
// instead of only the last one scanned through it.
func recordPivot(inv *model.Inventory, cfg Config, netStrs []string) {
	for i := range inv.Meta.Pivots {
		p := &inv.Meta.Pivots[i]
		if p.ProxyAddr == cfg.Socks5 && p.NearIP == cfg.PivotHostNearIP && p.FarIP == cfg.PivotHostFarIP {
			p.Networks = unionStrs(p.Networks, netStrs)
			if p.SelfIP == "" {
				p.SelfIP = inv.Meta.SelfIP
			}
			return
		}
	}
	inv.Meta.Pivots = append(inv.Meta.Pivots, model.Pivot{
		ProxyAddr: cfg.Socks5, SelfIP: inv.Meta.SelfIP,
		NearIP: cfg.PivotHostNearIP, FarIP: cfg.PivotHostFarIP, Networks: netStrs,
	})
}

func saveState(path string, inv *model.Inventory, done, netsDone []string, prog *discover.Progress) {
	st := state{Snapshot: inv.Snapshot(), Done: done, NetsDone: netsDone, Progress: prog.Copy(), Updated: time.Now()}
	b, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, b, 0o644) == nil {
		os.Rename(tmp, path)
	}
}

// Run performs the scan and returns the final snapshot.
func Run(ctx context.Context, cfg Config) (*model.Snapshot, error) {
	prof, ok := ratelimit.Profiles[cfg.Profile]
	if !ok {
		return nil, fmt.Errorf("unknown profile %q (paranoid|gentle|normal|fast)", cfg.Profile)
	}
	if cfg.PPS > 0 {
		prof.PPS = cfg.PPS
	}
	if cfg.Workers > 0 {
		prof.Workers = cfg.Workers
	}
	if cfg.Socks5 != "" && !cfg.ProfileExplicit {
		if prof.PPS < 150 {
			prof.PPS = 150
		}
		prof.HostGap = 0
		logx.Infof("socks5 mode: no -profile/-rate/-workers given, auto-raising the probe-rate cap to %.0f/s and dropping "+
			"the per-host gap (pass -profile/-rate explicitly to keep the slower %q default)", prof.PPS, cfg.Profile)
	}
	ifi, err := netutil.PickInterface(cfg.Iface)
	if err != nil {
		return nil, err
	}
	nets, self := netutil.LocalNets(ifi)
	if !self.IsValid() {
		return nil, fmt.Errorf("interface %s has no IPv4 address", ifi.Name)
	}
	if os.Geteuid() != 0 {
		logx.Warnf("not running as root: passive capture, ARP sweep and traceroute are limited " +
			"(use sudo, or: sudo setcap cap_net_raw,cap_net_admin+ep ./topnet)")
	}

	// ---- targets ----
	var targets []netip.Addr
	var netStrs []string
	if cfg.Targets == "" {
		for _, p := range nets {
			if p.Bits() < 22 {
				logx.Warnf("%s is large; limiting default targets to the /24 around %s (use -targets to override)", p, self)
				p = netip.PrefixFrom(self, 24)
			}
			targets = append(targets, netutil.PrefixHosts(p.Masked())...)
			netStrs = append(netStrs, p.Masked().String())
		}
	} else {
		targets, err = netutil.ParseTargets(cfg.Targets)
		if err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, t := range targets {
			s := netip.PrefixFrom(t, 24).Masked().String()
			if netutil.InAny(nets, t) {
				for _, p := range nets {
					if p.Masked().Contains(t) {
						s = p.Masked().String()
					}
				}
			}
			if !seen[s] {
				seen[s] = true
				netStrs = append(netStrs, s)
			}
		}
		sort.Strings(netStrs)
	}
	if cfg.MaxHosts > 0 && len(targets) > cfg.MaxHosts {
		return nil, fmt.Errorf("%d targets exceeds -max-hosts %d (raise it deliberately if you really mean it)", len(targets), cfg.MaxHosts)
	}
	netutil.Shuffle(targets)

	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return nil, err
	}
	// Hidden (dot-prefixed) so it doesn't clutter a vault folder listing
	// alongside the files you actually open.
	statePath := filepath.Join(cfg.OutDir, ".state.json")

	inv := model.NewInventory()
	var done, netsDone []string
	var marks map[string]int
	if cfg.Resume {
		b, err := os.ReadFile(statePath)
		if err != nil {
			// Fall back to the old, pre-v26 visible name, so an engagement
			// started before state.json was hidden can still be resumed.
			if b2, err2 := os.ReadFile(filepath.Join(cfg.OutDir, "state.json")); err2 == nil {
				b, err = b2, nil
			}
		}
		if err == nil {
			var st state
			if json.Unmarshal(b, &st) == nil && st.Snapshot != nil {
				inv.Load(st.Snapshot)
				done, netsDone, marks = st.Done, st.NetsDone, st.Progress
				logx.Infof("resuming: %d phases already done, %d hosts known", len(done), len(st.Snapshot.Hosts))
				newTarget := false
				for _, n := range netStrs {
					if !contains(netsDone, n) {
						newTarget = true
						break
					}
				}
				if newTarget {
					// Done only means the networks in NetsDone were fully
					// scanned; pointing -resume at a different/additional
					// subnet (the same pivot reaching a second network, say)
					// means every per-target phase still has to run against
					// it, even though it already ran against the old one.
					// The hosts already known from before stay in inv either
					// way - only the done/progress bookkeeping resets.
					logx.Infof("resume: -targets %s wasn't fully covered by the previous scan (%s) - "+
						"re-running phases for it, already-known hosts are kept",
						strings.Join(netStrs, ","), strings.Join(netsDone, ","))
					done, marks = nil, nil
				}
			}
		} else {
			logx.Warnf("no state file at %s, starting fresh", statePath)
		}
	}
	netsDone = unionStrs(netsDone, netStrs)
	prog := discover.NewProgress(marks)
	th := ratelimit.New(prof)
	priorNetworks := inv.Meta.Networks
	inv.Meta.Started = time.Now()
	inv.Meta.Level, inv.Meta.Profile, inv.Meta.Title = cfg.Level, prof.Name, cfg.Title
	inv.Meta.Interface = []string{ifi.Name}
	inv.Meta.Networks = unionStrs(priorNetworks, netStrs)
	inv.Meta.SelfIP = self.String()
	if cfg.SelfIP != "" {
		inv.Meta.SelfIP = cfg.SelfIP
	}
	if cfg.Socks5 != "" {
		recordPivot(inv, cfg, netStrs)
	}

	targetSet := make(map[netip.Addr]bool, len(targets))
	for _, t := range targets {
		targetSet[t] = true
	}
	env := &discover.Env{
		Ctx: ctx, Inv: inv, Th: th, Prog: prog, Iface: ifi, Self: self, Nets: nets, Targets: targets, TargetSet: targetSet, Workers: prof.Workers,
		Opt: discover.Options{Ports: cfg.Ports, Communities: cfg.Communities, DNSServer: cfg.DNSServer, DNSSweep: cfg.DNSSweep,
			Timeout: prof.Timeout, Promisc: true, TraceTargets: cfg.TraceTo},
	}
	env.Opt.Promisc = cfg.Promisc

	if cfg.Socks5 != "" {
		env.Opt.Socks5 = cfg.Socks5
		// A proxied connect crosses the whole pivot path (us -> proxy ->
		// target), so give it far more time than a direct-LAN probe, and
		// keep concurrency modest - we're sharing one tunnel, not a NIC.
		env.Opt.Timeout = cfg.Socks5Timeout
		if env.Opt.Timeout <= 0 {
			env.Opt.Timeout = 5 * time.Second
		}
		env.Workers = cfg.Socks5Workers
		if env.Workers <= 0 {
			env.Workers = 20
		}
		cfg.Skip = append(append([]string{}, cfg.Skip...), socksIncompatible...)
		cfg.Skip = append(cfg.Skip, "tcpping")
		logx.Warnf("socks5 mode (%s): forcing skip of %s - these need raw L2/L3 sockets or UDP broadcast/multicast, "+
			"which a SOCKS5 proxy cannot carry; only local, ports and banners can run through a pivot "+
			"(tcpping is also skipped here: ports already confirms liveness itself off the same connects, "+
			"so running tcpping first would just repeat that work against a narrower port list)",
			cfg.Socks5, strings.Join(socksIncompatible, ", "))
		logx.Infof("socks5 mode: timeout %s per probe, %d workers (override with -socks5-timeout / -socks5-workers)",
			env.Opt.Timeout, env.Workers)
		if prof.PPS <= 10 {
			// The global probes/sec cap (from -profile, "gentle" by
			// default) is almost always the real bottleneck on a pivoted
			// scan, not -socks5-timeout/-socks5-workers - those only raise
			// the ceiling per probe/worker, they don't touch this cap. At
			// 10 probes/s, a few hundred targets x several ping ports
			// easily takes minutes. If this isn't a stealth-sensitive
			// engagement, -profile normal or -profile fast (or a plain
			// -rate override) raises that cap by 6x-40x.
			logx.Infof("tip: still on the %q profile (%.0f probes/s cap) - if stealth doesn't matter here, "+
				"-profile normal or -profile fast (or -rate <n>) is usually what actually speeds up a pivoted scan, "+
				"more than -socks5-timeout/-socks5-workers alone", prof.Name, prof.PPS)
		}
	}

	if cfg.AssumeAlive {
		skip := discoveryPhases()
		cfg.Skip = append(append([]string{}, cfg.Skip...), skip...)
		for _, t := range targets {
			if t != self {
				inv.UpdateIP(t.String(), "", "manual", nil)
			}
		}
		cfg.PassiveTime = 0
		logx.Warnf("assume-alive mode: every -targets host is treated as already confirmed - skipping %s entirely; "+
			"only ports, smbname and banners run, straight to OS/service fingerprinting", strings.Join(skip, ", "))
	}

	logx.Infof("interface %s  self %s  networks %s", ifi.Name, self, strings.Join(netStrs, ","))
	logx.Infof("profile %s: %.0f probes/s max, %d workers, %v between probes to one host, level %d, %d targets",
		prof.Name, prof.PPS, prof.Workers, prof.HostGap, cfg.Level, len(targets))
	estimate(cfg, env, prof)

	// ---- passive listener runs for the whole scan ----
	// Skipped entirely in socks5 mode: it needs the same raw AF_PACKET
	// capture as arp/icmp, and there is no local segment to listen on when
	// everything goes out through a pivot anyway.
	pctx, pcancel := context.WithCancel(ctx)
	pdone := make(chan struct{})
	passiveStart := time.Now()
	if cfg.Socks5 == "" {
		penv := *env
		penv.Ctx = pctx
		go func() {
			defer close(pdone)
			if err := discover.Passive(&penv); err != nil {
				logx.Warnf("passive: %v", err)
			}
		}()
	} else {
		close(pdone)
		cfg.PassiveTime = 0
	}

	// periodic checkpoint
	cpStop := make(chan struct{})
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				saveState(statePath, inv, done, netsDone, prog)
			case <-cpStop:
				return
			}
		}
	}()

	var names []string
	for _, p := range phases() {
		if ctx.Err() != nil {
			break
		}
		if p.level > cfg.Level && !contains(cfg.Only, p.name) {
			continue
		}
		if len(cfg.Only) > 0 && !contains(cfg.Only, p.name) && p.name != "local" {
			continue
		}
		if contains(cfg.Skip, p.name) {
			continue
		}
		if contains(done, p.name) {
			logx.Infof("phase %s: already done (resume)", p.name)
			names = append(names, p.name)
			continue
		}
		logx.Infof("phase %s: %s", p.name, p.desc)
		t0 := time.Now()
		if err := p.fn(env); err != nil {
			logx.Warnf("phase %s: %v", p.name, err)
		}
		if ctx.Err() == nil {
			done = append(done, p.name)
			names = append(names, p.name)
		}
		all, conf := inv.Counts()
		logx.Okf("phase %s finished in %s - %d hosts known, %d confirmed", p.name, time.Since(t0).Round(time.Second), all, conf)
		saveState(statePath, inv, done, netsDone, prog)
	}

	// keep listening until the minimum passive time has elapsed
	if ctx.Err() == nil {
		if rest := cfg.PassiveTime - time.Since(passiveStart); rest > 0 {
			logx.Infof("passive: listening %s more (use -passive-time to change)", rest.Round(time.Second))
			ratelimit.Sleep(ctx, rest)
		}
	}
	pcancel()
	<-pdone
	close(cpStop)

	discover.BuildTopology(inv)
	Finalize(inv, netStrs)
	if cfg.AskUnknownOS {
		resolveUnknownOS(inv, targetSet)
	}
	inv.Meta.Finished = time.Now()
	inv.Meta.Phases = names
	saveState(statePath, inv, done, netsDone, prog) // state.json keeps everything, unfiltered, for -resume
	if th.Slowdowns() > 0 {
		logx.Warnf("rate was automatically reduced %d time(s) because of local socket errors", th.Slowdowns())
	}

	out := inv.Snapshot()
	if cfg.Socks5 != "" {
		before := len(out.Hosts)
		// Scoped to every network ever recorded for this -out (inv.Meta.
		// Networks, unioned above across every -resume run), not just this
		// run's own netStrs - otherwise a second subnet reached through the
		// same pivot would only ever get its own, separate diagram: each
		// run's export would drop every other subnet's hosts, so the two
		// panels and the earlier pivot-host match (painters.htb, say) could
		// never actually appear together in the same PNG/Excalidraw/.md set.
		out = scopeToTargets(out, inv.Meta.Networks)
		logx.Infof("socks5 mode: diagram/export scoped to %s (%d of %d discovered hosts kept - "+
			"your own LAN/VPN gateways are dropped, they're not part of what you pivoted into)",
			strings.Join(inv.Meta.Networks, ", "), len(out.Hosts), before)
	}
	return out, ctx.Err()
}

// scopeToTargets drops every host whose IP isn't inside one of the target
// prefixes (and any link that referenced a dropped host). Used only in
// -socks5 mode: the "local" phase always records the scanning machine's own
// interface, gateway and routes for context, which is useful on a normal LAN
// scan but is just noise (your home network, your VPN gateway...) when what
// you actually scanned is a target network reached through a pivot.
func scopeToTargets(snap *model.Snapshot, netStrs []string) *model.Snapshot {
	var prefixes []netip.Prefix
	for _, n := range netStrs {
		if p, err := netip.ParsePrefix(n); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	if len(prefixes) == 0 {
		return snap
	}
	kept := map[string]bool{}
	var hosts []*model.Host
	for _, h := range snap.Hosts {
		ip, err := netip.ParseAddr(h.PrimaryIP())
		if err != nil {
			continue
		}
		for _, p := range prefixes {
			if p.Contains(ip) {
				hosts = append(hosts, h)
				kept[h.ID] = true
				break
			}
		}
	}
	var links []model.Link
	for _, l := range snap.Links {
		if kept[l.A] && kept[l.B] {
			links = append(links, l)
		}
	}
	out := *snap
	out.Hosts, out.Links = hosts, links
	return &out
}

func estimate(cfg Config, e *discover.Env, p ratelimit.Profile) {
	onl := 0
	for _, t := range e.Targets {
		if e.OnLink(t) {
			onl++
		}
	}
	per := 1 / p.PPS
	logx.Infof("rough budget: ARP ~%s for %d on-link addresses; port scan ~%.0f probes per live host (~%s each at this rate)",
		time.Duration(float64(onl)*per*1.3*float64(time.Second)).Round(time.Second), onl, float64(len(cfg.Ports)),
		time.Duration(float64(len(cfg.Ports))*per*float64(time.Second)).Round(time.Second))
}

// Finalize assigns subnets and classifies every host. Safe to call repeatedly.
func Finalize(inv *model.Inventory, networks []string) {
	var prefixes []netip.Prefix
	for _, n := range networks {
		if p, err := netip.ParsePrefix(n); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	inv.Each(func(h *model.Host) {
		if ip, err := netip.ParseAddr(h.PrimaryIP()); err == nil && ip.Is4() && h.Subnet == "" {
			h.Subnet = netip.PrefixFrom(ip, 24).Masked().String()
			best := -1
			for _, p := range prefixes {
				if p.Contains(ip) && p.Bits() > best {
					best, h.Subnet = p.Bits(), p.Masked().String()
				}
			}
		}
		classify.Apply(h)
	})
}

// resolveUnknownOS asks on the terminal for any confirmed host classify
// still couldn't call Windows or Linux - see cmd/topnet's -ask-os flag.
// Only a plain number (1/2/3) is accepted; anything else re-prompts instead
// of silently falling through, so a stray keystroke can't end up
// mislabeling a host. Run after Finalize, so h.OS is already whatever the
// heuristics could manage; re-running classify.Apply on the answer lets it
// also redo h.Type (server vs pc, etc.) off the now-known OS, without this
// function needing to duplicate that logic.
//
// Filtered to targetSet (this run's own -targets), not every confirmed host
// in inv: "local" picks up your own LAN gateway/ARP-cache neighbours along
// the way (confirmed, but never asked for and dropped from the export's
// scoping anyway), and asking about those is just noise about a host that
// was never going to show up in the diagram.
func resolveUnknownOS(inv *model.Inventory, targetSet map[netip.Addr]bool) {
	var pending []*model.Host
	inv.Each(func(h *model.Host) {
		if !h.Confirmed || h.Self || h.OS != "unknown" {
			return
		}
		ip, err := netip.ParseAddr(h.PrimaryIP())
		if err != nil || !targetSet[ip] {
			return
		}
		pending = append(pending, h)
	})
	if len(pending) == 0 {
		return
	}
	reader := bufio.NewReader(os.Stdin)
	for _, h := range pending {
		label := h.PrimaryIP()
		if len(h.Names) > 0 {
			label += " (" + strings.Join(h.Names, ", ") + ")"
		}
		fmt.Printf("\n%s - couldn't tell the OS from what was found.\n  1) Windows\n  2) Linux\n  3) neither / leave unknown\n", label)
		for {
			fmt.Print("> ")
			line, err := reader.ReadString('\n')
			if err != nil {
				return // stdin closed (non-interactive run) - stop asking, leave the rest unknown
			}
			switch strings.TrimSpace(line) {
			case "1":
				h.OS = "windows"
			case "2":
				h.OS = "linux"
			case "3":
				// leave as unknown
			default:
				fmt.Println("just the number: 1, 2 or 3")
				continue
			}
			break
		}
		classify.Apply(h)
	}
}
