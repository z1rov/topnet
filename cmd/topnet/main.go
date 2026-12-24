// topnet - gentle, multi-method network mapper for Linux.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"topnet/internal/discover"
	"topnet/internal/export"
	"topnet/internal/logx"
	"topnet/internal/model"
	"topnet/internal/netutil"
	"topnet/internal/oui"
	"topnet/internal/ratelimit"
	"topnet/internal/render"
	"topnet/internal/scan"
)

const version = "0.5.3"

var bannerInfo = []string{"v" + version, "Author: z1rov (www.zirov.net)"}

// banner is the startup ASCII art, printed once via logx.Banner - colored
// in the same purple as the rest of the CLI's output, or plain text if
// colors are off/-q is set.
const banner = `╋┏┓┏┓┏┓┏┓╋
┗┗┛┣┛┛┗┗ ┗
   ┛      `

func usage() {
	logx.Banner(banner, bannerInfo...)
	fmt.Fprintf(os.Stderr, `topnet %s - gentle network discovery and diagram generator (Linux)

Usage:
  topnet scan   [flags]   discover devices and write the diagram (PNG) + inventory
  topnet render [flags]   re-draw a PNG from a previous inventory.json
  topnet ifaces           list network interfaces
  topnet version

Run "topnet scan -h" for all scan flags. Only scan networks you are authorised to scan.
`, version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "scan":
		os.Exit(cmdScan(os.Args[2:]))
	case "render":
		os.Exit(cmdRender(os.Args[2:]))
	case "ifaces":
		cmdIfaces()
	case "version", "-v", "--version":
		fmt.Println("topnet", version)
	default:
		usage()
		os.Exit(2)
	}
}

// parsePorts accepts the named profiles ("common"/"quick"/"none") on their
// own, but also lets one ride alongside explicit ports/ranges in the same
// comma list (e.g. "quick,3000,8443") - the special "add this one weird
// port too" case this was built for doesn't need its own separate flag,
// just a profile name treated as one more list entry instead of the
// only thing the whole string is allowed to be.
func parsePorts(s string) ([]int, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return discover.CommonPorts, nil
	case "none", "0":
		return nil, nil
	}
	seen := map[int]bool{}
	var out []int
	add := func(ports []int) {
		for _, x := range ports {
			if !seen[x] {
				seen[x] = true
				out = append(out, x)
			}
		}
	}
	for _, p := range strings.Split(s, ",") {
		p = strings.TrimSpace(p)
		switch strings.ToLower(p) {
		case "common", "top":
			add(discover.CommonPorts)
			continue
		case "quick":
			add(discover.QuickPorts)
			continue
		case "":
			continue
		}
		lo, hi := 0, 0
		if i := strings.IndexByte(p, '-'); i > 0 {
			lo, _ = strconv.Atoi(p[:i])
			hi, _ = strconv.Atoi(p[i+1:])
		} else {
			lo, _ = strconv.Atoi(p)
			hi = lo
		}
		if lo < 1 || hi > 65535 || hi < lo {
			return nil, fmt.Errorf("bad port spec %q", p)
		}
		for x := lo; x <= hi; x++ {
			add([]int{x})
		}
	}
	return out, nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	var cfg scan.Config
	var ports, comm, trace, only, skip, ouiFile, socksAddr, pivotIPs string
	var passive, socksTimeout time.Duration
	var noPNG, extra, showUnc, showPorts, verbose, quiet, noColor bool
	var maxW, socksWorkers int
	fs.StringVar(&cfg.Iface, "iface", "", "interface to use (default: the one holding the default route)")
	fs.StringVar(&cfg.Targets, "targets", "", "CIDRs, IPs, ranges (10.0.0.5-40) or @file; default: the interface's own subnet")
	fs.StringVar(&cfg.Profile, "profile", "gentle", "politeness: paranoid | gentle | normal | fast")
	fs.Float64Var(&cfg.PPS, "rate", 0, "override max probes per second")
	fs.IntVar(&cfg.Workers, "workers", 0, "override parallel workers")
	fs.IntVar(&cfg.Level, "level", 3, "1 passive only | 2 +ARP/ICMP/mDNS/SSDP/DNS | 3 +port scan, NetBIOS, banners | 4 +SNMP, traceroute")
	fs.StringVar(&only, "only", "", "run only these phases (comma list; 'local' always runs)")
	fs.StringVar(&skip, "skip", "", "skip these phases (comma list)")
	fs.DurationVar(&passive, "passive-time", 0, "minimum passive listening time (default 45s, 3m at level 1)")
	fs.StringVar(&ports, "ports", "common", "ports for the TCP scan: common (~49) | quick (10, OS/hostname/DC) | none | 22,80,8000-8100 "+
		"(a profile name and explicit ports can be mixed, e.g. quick,3000,8443, to add one odd port without losing the rest of the profile)")
	fs.StringVar(&comm, "snmp", "public", "SNMP v2c community strings to try, comma list ('none' disables)")
	fs.StringVar(&cfg.DNSServer, "dns", "", "DNS server for reverse lookups (default: system resolver)")
	fs.BoolVar(&cfg.DNSSweep, "dns-sweep", false, "PTR-query every target, keeping names of hosts never seen alive")
	fs.StringVar(&trace, "trace", "", "extra traceroute destinations (comma list of IPs)")
	fs.StringVar(&cfg.OutDir, "out", "topnet-out", "output directory")
	fs.StringVar(&cfg.Title, "title", "", "diagram title")
	fs.BoolVar(&cfg.Resume, "resume", false, "continue from <out>/.state.json")
	fs.IntVar(&cfg.MaxHosts, "max-hosts", 4096, "refuse target sets larger than this")
	fs.BoolVar(&cfg.Promisc, "promisc", true, "put the NIC in promiscuous mode while listening (needed on SPAN/mirror ports)")
	fs.StringVar(&ouiFile, "oui", "", "path to an IEEE oui.txt / nmap-mac-prefixes / wireshark manuf file")
	fs.BoolVar(&noPNG, "no-png", false, "skip the PNG")
	fs.BoolVar(&extra, "extra", false, "also write hosts.csv, flows.csv and topology.dot (skipped by default to keep the output folder lean)")
	fs.BoolVar(&showUnc, "show-unconfirmed", false, "draw hosts only named by DNS/DHCP and never seen alive")
	fs.BoolVar(&showPorts, "show-ports", false, "print open ports under each device")
	fs.IntVar(&maxW, "max-width", 2400, "wrap subnet panels beyond this PNG width")
	fs.BoolVar(&verbose, "v", false, "verbose")
	fs.BoolVar(&quiet, "q", false, "quiet")
	fs.BoolVar(&noColor, "no-color", false, "disable colored output (auto-disabled already when not a terminal)")
	fs.StringVar(&socksAddr, "socks5", "", "host:port of a SOCKS5 proxy (chisel --reverse, ssh -D, ligolo socks...); "+
		"pivots tcpping/ports/banners through it and auto-skips arp/icmp/mdns/ssdp/nbns/snmp/trace/dnsptr")
	fs.DurationVar(&socksTimeout, "socks5-timeout", 0, "per-probe timeout through -socks5 (default 5s)")
	fs.IntVar(&socksWorkers, "socks5-workers", 0, "worker cap through -socks5 (default 20; it's one shared tunnel, not a NIC)")
	fs.StringVar(&cfg.SelfIP, "self-ip", "", "override the \"YOU\" address shown in the -socks5 pivot-chain diagram "+
		"(needed with a reverse tunnel - chisel --reverse etc - since the proxy is a local port and the far end "+
		"actually sees your VPN/tun IP, not your default-route interface)")
	fs.StringVar(&pivotIPs, "pivot-ips", "", "that box's two addresses, \"near,far\" - near = reachable from your "+
		"side (VPN/attacker network), far = its address on the target's internal network. If far matches a host "+
		"this scan actually found, its name is filled in automatically - no separate label flag needed")
	fs.BoolVar(&cfg.AssumeAlive, "assume-alive", false, "skip every liveness/discovery phase (arp, icmp, mdns, ssdp, "+
		"tcpping, dnsptr, nbns, snmp, trace) and treat every -targets host as already confirmed - for when you already "+
		"know exactly which IPs are up (e.g. from nxc/another tool) and just want OS/service fingerprinting, as fast "+
		"and quiet as possible; -targets already accepts a comma list or @file")
	fs.BoolVar(&cfg.AskUnknownOS, "ask-os", false, "when a confirmed host can't be classified Windows/Linux from its "+
		"banners/ports alone, ask on the terminal instead of leaving it as unknown in the diagram")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: topnet scan [flags]\n\nPhases:\n")
		for _, l := range scan.PhaseNames() {
			fmt.Fprintln(os.Stderr, "  "+l)
		}
		fmt.Fprintf(os.Stderr, "  (passive listening - ARP, DHCP, mDNS, SSDP, LLDP, CDP, STP, traffic flows - runs during the whole scan,\n"+
			"   skipped entirely when -socks5 is set)\n\nFlags:\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	logx.Verbose, logx.Quiet = verbose, quiet
	if noColor {
		logx.NoColor = true
	}
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "profile", "rate", "workers":
			cfg.ProfileExplicit = true
		}
	})

	var err error
	if cfg.Ports, err = parsePorts(ports); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if strings.ToLower(comm) != "none" {
		cfg.Communities = splitList(comm)
	}
	cfg.Only, cfg.Skip = splitList(only), splitList(skip)
	if trace != "" {
		ts, err := netutil.ParseTargets(trace)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		cfg.TraceTo = ts
	}
	if passive == 0 {
		passive = 45 * time.Second
		if cfg.Level == 1 {
			passive = 3 * time.Minute
		}
	}
	cfg.PassiveTime = passive
	cfg.Socks5, cfg.Socks5Timeout, cfg.Socks5Workers = socksAddr, socksTimeout, socksWorkers
	if pivotIPs != "" {
		parts := strings.SplitN(pivotIPs, ",", 2)
		cfg.PivotHostNearIP = strings.TrimSpace(parts[0])
		if len(parts) > 1 {
			cfg.PivotHostFarIP = strings.TrimSpace(parts[1])
		}
	}
	logx.Banner(banner, bannerInfo...)
	loadOUI(ouiFile)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); stop() }() // a second Ctrl-C kills the process immediately

	snap, err := scan.Run(ctx, cfg)
	if snap == nil {
		logx.Errorf("%v", err)
		return 1
	}
	if err != nil {
		logx.Warnf("interrupted - writing what was found so far (resume with -resume)")
	}
	ro := render.Options{Title: cfg.Title, ShowUnconfirmed: showUnc, ShowPorts: showPorts, MaxWidth: maxW}
	var exPivot *export.PivotSummary
	if cfg.Socks5 != "" {
		// snap.Hosts is already scoped to the target network at this point
		// (scan.Run drops our own machine - it's not part of what we pivoted
		// into), so the self IP for the breadcrumb comes from Meta instead.
		selfIP := snap.Meta.SelfIP
		if selfIP == "" {
			selfIP = "?"
		}
		pc := &render.PivotChain{SelfIP: selfIP, ProxyAddr: cfg.Socks5}
		for _, rec := range snap.Meta.Pivots {
			if rec.ProxyAddr == cfg.Socks5 && rec.NearIP == cfg.PivotHostNearIP && rec.FarIP == cfg.PivotHostFarIP {
				pc.Networks = rec.Networks
				if len(rec.Networks) > 1 {
					logx.Infof("pivot: this proxy has reached %d subnets across earlier -resume runs (%s) - "+
						"drawing a line to each", len(rec.Networks), strings.Join(rec.Networks, ", "))
				}
				break
			}
		}
		if cfg.PivotHostNearIP != "" || cfg.PivotHostFarIP != "" {
			pc.Intermediate = &render.PivotHop{
				NearIP: cfg.PivotHostNearIP,
				FarIP:  cfg.PivotHostFarIP,
			}
			// Auto-match: if -pivot-ips' target-side address is actually one
			// of the hosts this same scan found, it's not just a label -
			// it's that specific device. There's no manual label flag
			// anymore - the name is always deduced: from the matched host
			// when there is one, or just the bare IP when there isn't.
			if cfg.PivotHostFarIP != "" {
				if mh := findHostByIP(snap, cfg.PivotHostFarIP); mh != nil {
					pc.Intermediate.MatchedHostID = mh.ID
					pc.Intermediate.MatchedIconKind = render.IconKind(mh.Type, mh.OS)
					pc.Intermediate.MatchedOS = mh.OS
					pc.Intermediate.MatchedDomain = mh.Domain
					name := mh.DisplayName()
					if name == "" {
						name = mh.PrimaryIP()
					}
					pc.Intermediate.Label = name
					logx.Infof("pivot: %s matches %s in this scan - pointing the diagram at it", cfg.PivotHostFarIP, pc.Intermediate.Label)
				}
			}
		}
		ro.PivotChain = pc
		exPivot = &export.PivotSummary{SelfIP: selfIP, ProxyAddr: cfg.Socks5}
		if pc.Intermediate != nil {
			exPivot.Label, exPivot.NearIP, exPivot.FarIP = pc.Intermediate.Label, pc.Intermediate.NearIP, pc.Intermediate.FarIP
			exPivot.MatchedHostID = pc.Intermediate.MatchedHostID
			if exPivot.Label == "" {
				exPivot.Label = cfg.PivotHostFarIP
			}
		}
	}
	if werr := writeOutputs(snap, cfg.OutDir, !noPNG, extra, ro, exPivot); werr != nil {
		logx.Errorf("%v", werr)
		return 1
	}
	return 0
}

// findHostByIP returns the host in snap whose IPs include ip, or nil.
func findHostByIP(snap *model.Snapshot, ip string) *model.Host {
	for _, h := range snap.Hosts {
		for _, hip := range h.IPs {
			if hip == ip {
				return h
			}
		}
	}
	return nil
}

func loadOUI(path string) {
	if path != "" {
		if n, err := oui.Load(path); err != nil {
			logx.Warnf("oui: %v", err)
		} else {
			logx.Infof("oui: %d prefixes loaded from %s", n, path)
		}
		return
	}
	if n := oui.AutoLoad(); n > 0 {
		logx.Debugf("oui: %d vendor prefixes loaded", n)
	} else {
		logx.Infof("oui: no vendor database found (apt install ieee-data, or pass -oui FILE) - vendor names limited")
	}
}

func writeOutputs(snap *model.Snapshot, dir string, png, extra bool, ro render.Options, exPivot *export.PivotSummary) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	// inventory.json doesn't live inside the vault/-out folder - it's raw
	// scan data, not something to read in Obsidian. Instead it goes to a
	// single shared spot (~/.topnet/inventories/), one file per engagement
	// (named after the -out folder), so re-scanning the same engagement -
	// another subnet, another pivot hop, with -resume - keeps building on
	// the same file instead of scattering copies across vaults.
	invPath, iperr := inventoryPath(dir)
	if iperr != nil {
		logx.Warnf("could not resolve ~/.topnet (%v) - writing inventory.json into %s instead", iperr, dir)
		invPath = filepath.Join(dir, "inventory.json")
	}
	if err := export.JSON(snap, invPath); err != nil {
		return err
	}
	// hosts.csv/flows.csv/topology.dot are raw exports for scripting/
	// Graphviz, not for reading - skipped by default so the folder isn't
	// cluttered with files nobody opens; -extra brings them back.
	if extra {
		export.CSV(snap, filepath.Join(dir, "hosts.csv"))
		export.FlowsCSV(snap, filepath.Join(dir, "flows.csv"))
		export.DOT(snap, filepath.Join(dir, "topology.dot"))
	}
	all, conf := len(snap.Hosts), 0
	counts := map[string]int{}
	for _, h := range snap.Hosts {
		if h.Confirmed {
			conf++
			counts[h.Type]++
		}
	}
	var parts []string
	for k, v := range counts {
		parts = append(parts, fmt.Sprintf("%d %s", v, k))
	}
	sort.Strings(parts)
	logx.Okf("result: %d devices (%d confirmed alive): %s", all, conf, strings.Join(parts, ", "))
	pngName := ""
	if png {
		pngName = "network-map.png"
		p := filepath.Join(dir, pngName)
		if err := render.PNG(snap, p, ro); err != nil {
			return err
		}
		logx.Infof("diagram (PNG, for quick viewing): %s", p)
	}
	// The .md report's own diagram is this Excalidraw scene, not the PNG -
	// an editable file you can keep opening and rearranging as the
	// engagement grows, not a picture frozen at this one scan.
	excaliName := "network-map.excalidraw"
	if err := export.Excalidraw(snap, filepath.Join(dir, excaliName), exPivot); err != nil {
		return err
	}
	pivotHostID := ""
	if exPivot != nil {
		pivotHostID = exPivot.MatchedHostID
	}
	if err := export.Markdown(snap, dir, pivotHostID); err != nil {
		return err
	}
	// Summary.md: one for the whole engagement, created once and never
	// overwritten, so notes/creds you write by hand survive every later
	// -resume or re-scan. When the PNG exists, it's embedded at the top so
	// the overview is visible without leaving Obsidian.
	if err := export.WriteSummary(snap, dir, pngName); err != nil {
		return err
	}
	logx.Infof("report: each host's .md lives under its own subnet folder, e.g. 172-16-8-0/")
	logx.Infof("diagram: %s - open with excalidraw.com or Obsidian's Excalidraw plugin", filepath.Join(dir, excaliName))
	extraNote := ""
	if extra {
		extraNote = " hosts.csv flows.csv topology.dot"
	}
	logx.Infof("files in %s:%s %s Summary.md <subnet-slug>/<host>.md", dir, extraNote, excaliName)
	logx.Infof("raw inventory: %s (not in the vault folder - re-scan this same -out, e.g. with -resume and a new -targets, and it keeps building on this same file)", invPath)
	logx.Infof("tip: point -out straight at your notes vault (e.g. -out ~/Documents/Notes/CAPE-engagement1) to skip copying files over by hand")
	return nil
}

// inventoryPath returns ~/.topnet/inventories/<engagement>.json for the
// engagement at outDir (named after outDir's own folder name), creating the
// directory if needed. Kept separate from -out so the raw JSON doesn't sit
// in a notes vault alongside the files you actually read, and shared by
// name across runs so re-scanning the same engagement (more hosts, another
// subnet) updates one file instead of leaving copies behind.
func inventoryPath(outDir string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	base := filepath.Base(filepath.Clean(outDir))
	if base == "" || base == "." || base == string(filepath.Separator) {
		base = "default"
	}
	dir := filepath.Join(home, ".topnet", "inventories")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return filepath.Join(dir, base+".json"), nil
}

func cmdRender(args []string) int {
	fs := flag.NewFlagSet("render", flag.ExitOnError)
	in := fs.String("i", "topnet-out/inventory.json", "inventory.json produced by scan")
	out := fs.String("o", "", "output PNG (default: next to the input)")
	title := fs.String("title", "", "diagram title")
	unc := fs.Bool("show-unconfirmed", false, "draw hosts never seen alive")
	ports := fs.Bool("show-ports", false, "print open ports under each device")
	maxW := fs.Int("max-width", 2400, "wrap subnet panels beyond this width")
	ouiFile := fs.String("oui", "", "OUI database file")
	fs.Parse(args)
	snap, err := export.ReadJSON(*in)
	if err != nil {
		logx.Errorf("%v", err)
		return 1
	}
	loadOUI(*ouiFile)
	inv := model.NewInventory()
	inv.Load(snap)
	scan.Finalize(inv, snap.Meta.Networks)
	snap = inv.Snapshot()
	if *out == "" {
		*out = filepath.Join(filepath.Dir(*in), "network-map.png")
	}
	if err := render.PNG(snap, *out, render.Options{Title: *title, ShowUnconfirmed: *unc, ShowPorts: *ports, MaxWidth: *maxW}); err != nil {
		logx.Errorf("%v", err)
		return 1
	}
	fmt.Println("wrote", *out)
	return 0
}

func cmdIfaces() {
	gw, dev := netutil.DefaultRoute()
	all, _ := net.Interfaces()
	for _, i := range all {
		nets, _ := netutil.LocalNets(&i)
		var ps []string
		for _, n := range nets {
			ps = append(ps, n.String())
		}
		mark := ""
		if i.Name == dev {
			mark = "  <- default route via " + gw.String()
		}
		fmt.Printf("%-12s %-18s %-8s %s%s\n", i.Name, i.HardwareAddr, flagStr(i.Flags), strings.Join(ps, ","), mark)
	}
	_ = netip.Addr{}
	_ = ratelimit.Profiles
}

func flagStr(f net.Flags) string {
	if f&net.FlagUp != 0 {
		return "up"
	}
	return "down"
}
