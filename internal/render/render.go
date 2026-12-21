package render

import (
	"fmt"
	"image/png"
	"math"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"topnet/internal/model"
)

// Options controls the diagram.
type Options struct {
	Title           string
	ShowUnconfirmed bool // also draw hosts only listed in DNS/DHCP (never seen alive)
	ShowPorts       bool // third label line lists open ports instead of vendor/OS
	MaxWidth        int  // wrap subnet panels beyond this width (default 2400)
	PivotChain      *PivotChain
}

// PivotChain, when non-nil, draws a small breadcrumb strip under the title:
// you (SelfIP) -> ProxyAddr (the SOCKS5 proxy/pivot) -> the scanned network(s).
// Populated from -socks5 and the local interface's address; nil on a plain
// on-link scan, where there's no pivot to show.
type PivotChain struct {
	SelfIP       string // your own IP, as seen on the interface that dialled out
	ProxyAddr    string // host:port of the chisel/ssh/ligolo SOCKS5 endpoint
	Intermediate *PivotHop
	// Networks lists every subnet (CIDR) ever scanned through this exact
	// proxy/near/far combo, across every -resume run against this -out
	// directory (model.Pivot.Networks) - a connector line is drawn from
	// this breadcrumb to each one of their panels, so a pivot that can
	// already reach a second subnet with no extra hop shows as one node
	// fanning out to both, not as two disconnected scans.
	Networks []string
}

// PivotHop is the dual-homed box in the middle of a reverse-tunnel pivot
// (the already-compromised host that dialled *out* to your chisel server):
// it has one address on your side (the VPN/attack network) and another on
// the target's internal network. Both get drawn so the pivot path reads as
// an actual two-hop diagram instead of a single opaque "proxy address".
type PivotHop struct {
	Label  string // hostname/IP label for the box itself, e.g. its IP on your side
	NearIP string // its address reachable from your side (VPN/attacker network)
	FarIP  string // its address on the target's internal network
	// MatchedHostID, when set, is the ID of a host actually found in this
	// same scan whose IP equals FarIP - i.e. the pivot box isn't just an
	// abstract label, it's a specific device sitting in the subnet panels
	// below. When set, the breadcrumb drops the separate generic "Target"
	// node entirely and instead draws one arrow straight from the pivot
	// node down to that exact host's real icon in its panel - the pivot
	// box IS the way into the target network, so there's nothing left to
	// point at beyond it.
	MatchedHostID string
	// MatchedIconKind, set together with MatchedHostID, is the matched
	// host's own icon (IconKind(host.Type, host.OS)) - the pivot node is
	// drawn as that real icon instead of a generic router, since it's
	// literally that machine.
	MatchedIconKind string
	// MatchedOS/MatchedDomain carry the matched host's OS (for the same
	// corner OS badge drawHost puts on every other server/router/etc icon
	// in the diagram) and domain (shown as its own line, same as a host in
	// the grid), so the breadcrumb node isn't the only icon in the whole
	// diagram with no OS marking.
	MatchedOS     string
	MatchedDomain string
}

const (
	// cellW widened and cellH grown to fit a 4th text line (the domain,
	// drawn separately from the OS line - see drawHost) plus the
	// occasional 2-line wrapped name (wrapName), without crowding the next
	// row or forcing fit() to ellipsize names that would fit on two lines.
	cellW, cellH = 156, 148
	iconSz       = 54.0
	margin       = 44
	railW        = 36
	panelPad     = 16
	headerH      = 40
	secGap       = 18
)

var (
	colBG      = hex(0xf1f5f9)
	colPanel   = hex(0xffffff)
	colPanelBd = hex(0x94a3b8) // darker neutral grey, was a faint violet tint
	colText    = hex(0x0f172a)
	colMuted   = hex(0x475569) // darker grey, was 0x64748b
	colFaint   = hex(0x64748b) // darker grey, was 0x94a3b8
	colL2      = hex(0x64748b)
	colLLDP    = hex(0xc026d3) // fuchsia, was teal
	colRoute   = hex(0x9333ea) // intense purple, was orange
	colInet    = hex(0xe11d48) // intense rose-red, was plain red
	colAccent  = hex(0x7c3aed) // violet-600: title banner, legend box, pivot chips
	colAccent2 = hex(0xdb2777) // rose/magenta-600: paired with colAccent for two-tone accents
)

type placed struct {
	h      *model.Host
	cx, cy float64 // icon centre, relative to the container origin
}

type bus struct{ x1, y1, x2, y2 float64 }

type panel struct {
	key       string
	title     string
	w, h      float64
	items     []placed
	buses     []bus
	headLinks [][2]int // indices into items of linked infrastructure heads
	x, y      float64
	nHosts    int
}

func hostIP(h *model.Host) netip.Addr {
	a, _ := netip.ParseAddr(h.PrimaryIP())
	return a
}

func isCore(h *model.Host) bool {
	return h.Gateway || h.Type == "router" || h.Type == "firewall"
}
func isInfra(h *model.Host) bool {
	return h.Type == "switch" || h.Type == "ap" || h.Type == "network"
}

func subnetOf(h *model.Host, fallback string) string {
	if h.Subnet != "" {
		return h.Subnet
	}
	if a := hostIP(h); a.Is4() {
		return netip.PrefixFrom(a, 24).Masked().String()
	}
	return fallback
}

// PNG renders the snapshot to path.
func PNG(snap *model.Snapshot, path string, opt Options) error {
	if opt.MaxWidth <= 0 {
		opt.MaxWidth = 2400
	}
	f := loadFonts()
	var hosts []*model.Host
	hidden := 0
	for _, h := range snap.Hosts {
		if h.Confirmed || opt.ShowUnconfirmed {
			hosts = append(hosts, h)
		} else {
			hidden++
		}
	}
	byID := map[string]*model.Host{}
	selfSubnet := ""
	for _, h := range hosts {
		byID[h.ID] = h
		if h.Self {
			selfSubnet = subnetOf(h, "")
		}
	}
	if selfSubnet == "" && len(snap.Meta.Networks) > 0 {
		selfSubnet = snap.Meta.Networks[0]
	}
	if selfSubnet == "" {
		selfSubnet = "LAN"
	}

	// If the pivot box was matched to a real host (see cmd/topnet's IP-based
	// auto-match), that host still gets its own prominent node in the
	// breadcrumb above AND keeps its normal spot in its subnet panel's grid -
	// it's a real device in that subnet and the panel's own device count
	// should say so. drawHost tags it with a small "PIVOT" badge (see
	// drawPivotBadge) so it reads as the same device in both places instead
	// of looking like an unrelated duplicate. Still remember which panel it
	// lives in, for the breadcrumb connector line below.
	var pivotMatchSubnet string
	pivotMatchFound := false
	if opt.PivotChain != nil && opt.PivotChain.Intermediate != nil && opt.PivotChain.Intermediate.MatchedHostID != "" {
		mid := opt.PivotChain.Intermediate.MatchedHostID
		if mh, ok := byID[mid]; ok {
			pivotMatchSubnet = subnetOf(mh, selfSubnet)
			pivotMatchFound = true
		}
	}

	var core []*model.Host
	groups := map[string][]*model.Host{}
	for _, h := range hosts {
		if isCore(h) {
			core = append(core, h)
			continue
		}
		k := subnetOf(h, selfSubnet)
		groups[k] = append(groups[k], h)
	}
	sort.Slice(core, func(i, j int) bool {
		if core[i].Gateway != core[j].Gateway {
			return core[i].Gateway
		}
		return core[i].ID < core[j].ID
	})
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if (keys[i] == selfSubnet) != (keys[j] == selfSubnet) {
			return keys[i] == selfSubnet
		}
		return keys[i] < keys[j]
	})
	l2 := map[string]map[string]bool{} // infra id -> attached host ids
	for _, l := range snap.Links {
		if l.Kind != "l2" {
			continue
		}
		for _, p := range [][2]string{{l.A, l.B}, {l.B, l.A}} {
			if a := byID[p[0]]; a != nil && isInfra(a) {
				if l2[p[0]] == nil {
					l2[p[0]] = map[string]bool{}
				}
				l2[p[0]][p[1]] = true
			}
		}
	}

	var panels []*panel
	for _, k := range keys {
		panels = append(panels, buildPanel(k, groups[k], l2, snap.Links, f))
	}

	// ---- shelf packing of panels ----
	inner := opt.MaxWidth - 2*margin - railW
	widest := 0.0
	for _, p := range panels {
		widest = math.Max(widest, p.w)
	}
	if float64(inner) < widest {
		inner = int(widest)
	}
	type shelf struct {
		ps []*panel
		w  float64
		h  float64
	}
	var shelves []*shelf
	cur := &shelf{}
	for _, p := range panels {
		if len(cur.ps) > 0 && cur.w+36+p.w > float64(inner) {
			shelves = append(shelves, cur)
			cur = &shelf{}
		}
		if len(cur.ps) > 0 {
			cur.w += 36
		}
		cur.w += p.w
		cur.ps = append(cur.ps, p)
		cur.h = math.Max(cur.h, p.h)
	}
	if len(cur.ps) > 0 {
		shelves = append(shelves, cur)
	}
	contentW := 0.0
	for _, s := range shelves {
		contentW = math.Max(contentW, s.w)
	}

	// ---- header / core row sizing ----
	showNet := len(core) > 0
	for _, l := range snap.Links {
		if l.A == model.InternetID || l.B == model.InternetID {
			showNet = true
		}
	}
	coreW := float64(len(core)*cellW + 40)
	W := int(math.Max(math.Max(contentW+railW, coreW), 1100)) + 2*margin
	y := float64(margin)
	titleY := y + 24
	y += 70
	var pivotY float64
	if opt.PivotChain != nil {
		pivotY = y
		y += 120 // icon + title + up to two address lines, see drawPivotChain
	}
	var inetY, coreY float64
	if showNet {
		inetY = y + 40
		y += 100
	}
	if len(core) > 0 {
		coreY = y + 36
		y += cellH + 10
	}
	bbY := y + 14
	y += 46
	railX := float64(margin) + railW/2 - 8
	for _, s := range shelves {
		s.h += 0
	}
	shelfTop := make([]float64, len(shelves))
	shelfBus := make([]float64, len(shelves))
	for i, s := range shelves {
		shelfBus[i] = y
		y += 26
		shelfTop[i] = y
		xx := float64(margin + railW)
		for _, p := range s.ps {
			p.x, p.y = xx, y
			xx += p.w + 36
		}
		y += s.h + 30
	}
	// perGatewayLinks is true only when every core device is its own
	// subnet's one and only gateway/firewall, and every panel has exactly
	// one of them (a clean 1:1 pairing, e.g. two pivoted subnets each with
	// their own OPNsense). Only then does each gateway get a direct dashed
	// line straight down to its own panel instead of all of them sharing
	// one backbone trunk - with one gateway per subnet that shared rail was
	// just an indirect way of saying what a direct line says better, and
	// made the dedicated pivot-to-second-subnet line below look like it was
	// retracing the same path. Any messier case (no gateway detected, one
	// gateway serving several panels, a router mixed in) falls back to the
	// original shared-trunk backbone, unchanged.
	coreForSubnet := map[string]*model.Host{}
	for _, h := range core {
		if !(h.Gateway || h.Type == "firewall") {
			coreForSubnet = nil
			break
		}
		sn := subnetOf(h, selfSubnet)
		if coreForSubnet[sn] != nil {
			coreForSubnet = nil
			break
		}
		coreForSubnet[sn] = h
	}
	perGatewayLinks := len(coreForSubnet) > 1 && len(coreForSubnet) == len(core) && len(coreForSubnet) == len(panels)
	if perGatewayLinks {
		for _, p := range panels {
			if coreForSubnet[p.key] == nil {
				perGatewayLinks = false
				break
			}
		}
	}

	legendKinds := legendFor(hosts)
	// Only list a line style in the legend if it's actually drawn
	// somewhere in this diagram - a key entry for "LLDP / CDP neighbour"
	// or "routed hop" when no such link was ever found just adds rows the
	// reader has to disregard, and self-reported "doesn't even appear in
	// the drawing" confusion.
	usedLinkKind := map[string]bool{}
	for _, l := range snap.Links {
		usedLinkKind[l.Kind] = true
	}
	for _, h := range core {
		if h.Gateway || h.Type == "firewall" {
			usedLinkKind["gateway"] = showNet
			break
		}
	}
	usedLinkKind["gwlink"] = perGatewayLinks
	legendLineItems := make([]legendLineItem, 0, len(allLineStyles))
	for _, it := range allLineStyles {
		if usedLinkKind[it.kind] {
			legendLineItems = append(legendLineItems, it)
		}
	}
	legendBoxW := 420
	if legendBoxW > W-2*margin {
		legendBoxW = W - 2*margin
	}
	legendIconsPerRow := (legendBoxW - 24) / 140
	if legendIconsPerRow < 1 {
		legendIconsPerRow = 1
	}
	legendIconRows := (len(legendKinds) + legendIconsPerRow - 1) / legendIconsPerRow
	if legendIconRows < 1 {
		legendIconRows = 1
	}
	// Mirrors drawLegend's own layout math exactly (header+divider(42) +
	// gap-before-icons(30) + icon rows + gap-after-icons(30) + optional
	// line-style divider+rows + footer gap(10) + two footer lines(~18) +
	// bottom breathing room(10)) rather than a rough constant - a mismatch
	// here is exactly what let the footer text sit right on the rounded
	// bottom border before.
	legendH := 42 + 30 + (legendIconRows-1)*38 + 30 + 10 + 18 + 10
	if len(legendLineItems) > 0 {
		legendH += 20 + len(legendLineItems)*24
	}
	H := int(y) + 10 + legendH + 30

	c := NewCanvas(W, H, colBG)

	// ---- title ----
	title := opt.Title
	if title == "" {
		title = snap.Meta.Title
	}
	if title == "" {
		title = "Network map"
	}
	c.Text(f.Title, margin, titleY, title, colText, 0)
	conf := 0
	for _, h := range hosts {
		if h.Confirmed {
			conf++
		}
	}
	sub := fmt.Sprintf("%d devices", len(hosts))
	if len(snap.Meta.Networks) > 0 {
		sub += "  ·  " + strings.Join(snap.Meta.Networks, ", ")
	}
	when := snap.Meta.Finished
	if when.IsZero() {
		when = time.Now()
	}
	sub += "  ·  " + when.Format("2006-01-02 15:04")
	if hidden > 0 {
		sub += fmt.Sprintf("  ·  %d unconfirmed hidden", hidden)
	}
	c.Text(f.Reg, margin, titleY+22, sub, colMuted, 0)

	var pivotAnchor, pivotRightAnchor pt
	var hasPivotAnchor bool
	if opt.PivotChain != nil {
		target := "target network"
		if len(snap.Meta.Networks) > 0 {
			target = strings.Join(snap.Meta.Networks, ", ")
		}
		pivotAnchor, pivotRightAnchor, hasPivotAnchor = drawPivotChain(c, f, margin, int(pivotY), opt.PivotChain, target)
	}

	// ---- core row ----
	cx0 := float64(W)/2 - float64(len(core)*cellW)/2
	corePos := map[string][2]float64{}
	for i, h := range core {
		corePos[h.ID] = [2]float64{cx0 + float64(i)*cellW + cellW/2, coreY}
	}
	midX := float64(W) / 2
	if showNet {
		// internet -> gateways
		for _, h := range core {
			if !(h.Gateway || h.Type == "firewall") {
				continue
			}
			p := corePos[h.ID]
			ym := inetY + 56
			c.Polyline([]pt{{midX, inetY + 30}, {midX, ym}, {p[0], ym}, {p[0], p[1] - iconSz/2 - 2}}, 2.4, colInet)
		}
	}
	// links between core devices
	for _, l := range snap.Links {
		a, b := corePos[l.A], corePos[l.B]
		_, okA := corePos[l.A]
		_, okB := corePos[l.B]
		if okA && okB && l.Kind != "l2" {
			drawLinkLine(c, a[0], a[1], b[0], b[1], l.Kind)
		}
	}
	// backbone - only drawn when there's a real core device (a detected
	// gateway/router) to anchor it to. Without one, this rail was floating
	// brackets connecting the breadcrumb to a subnet panel for no reason -
	// the exact "connects to nothing" problem buildPanel's own buses
	// already avoid, and the duplicate line it drew alongside the
	// dedicated pivot-match connector below is what looked like a double
	// line in a pivoted scan with no detected gateway.
	if perGatewayLinks {
		// Each gateway is the one and only firewall for its own subnet, so
		// it gets a direct dashed line straight down to its own panel -
		// clearer than funnelling every gateway through one shared trunk
		// when there's no actual sharing going on.
		for _, h := range core {
			p := corePos[h.ID]
			sn := subnetOf(h, selfSubnet)
			for _, pnl := range panels {
				if pnl.key != sn {
					continue
				}
				tx, ty := pnl.x+pnl.w/2, pnl.y
				c.Dashed(p[0], p[1]+iconSz/2+2, p[0], bbY, 2.4, 9, 6, colL2)
				c.Dashed(p[0], bbY, tx, bbY, 2.4, 9, 6, colL2)
				c.Dashed(tx, bbY, tx, ty, 2.4, 9, 6, colL2)
			}
		}
	} else {
		var bbXs []float64
		for _, h := range core {
			p := corePos[h.ID]
			bbXs = append(bbXs, p[0])
			c.Line(p[0], p[1]+iconSz/2+52, p[0], bbY, 2.4, colL2)
		}
		if len(core) > 0 && len(shelves) > 0 {
			trunkX := railX
			if len(shelves) == 1 {
				// A single row of panels doesn't need the shared left-margin
				// rail that multiple rows fan out from - that only made sense
				// as a common trunk several shelves could branch off at
				// different heights. With one shelf it just forced a pointless
				// detour out to the margin and back, so the trunk sits under
				// the core devices themselves instead, going straight down.
				minC, maxC := bbXs[0], bbXs[0]
				for _, v := range bbXs {
					minC, maxC = math.Min(minC, v), math.Max(maxC, v)
				}
				trunkX = (minC + maxC) / 2
			} else {
				bbXs = append(bbXs, railX)
			}
			minX, maxX := bbXs[0], bbXs[0]
			for _, v := range bbXs {
				minX, maxX = math.Min(minX, v), math.Max(maxX, v)
			}
			c.Line(minX, bbY, maxX, bbY, 2.4, colL2)
			c.Line(trunkX, bbY, trunkX, shelfBus[len(shelves)-1], 2.4, colL2)
			for i, s := range shelves {
				last := s.ps[len(s.ps)-1]
				c.Line(trunkX, shelfBus[i], last.x+last.w/2, shelfBus[i], 2.4, colL2)
				for _, p := range s.ps {
					c.Line(p.x+p.w/2, shelfBus[i], p.x+p.w/2, p.y, 2.4, colL2)
				}
			}
		}
	}
	// internet icon & core icons
	if showNet {
		DrawIcon(c, f, "internet", midX, inetY, 78)
		c.Text(f.Bold, midX+48, inetY+4, "Internet", colText, 0)
	}
	for _, h := range core {
		p := corePos[h.ID]
		drawHost(c, f, h, p[0], p[1], opt)
	}
	// panels
	for _, p := range panels {
		drawPanel(c, f, p, opt)
	}
	// Pivot-host connecting line(s): from the pivot-chain node to every
	// subnet panel it reaches, same way the breadcrumb earlier also just
	// points at "target network" rather than a specific device. The matched
	// host's own subnet (pivotMatchSubnet) gets the plain solid line, same
	// style as every other panel connector - it's the one real hop the
	// breadcrumb itself represents. A second (or third...) subnet reached
	// through the same pivot across earlier -resume runs (pivotChain.
	// Networks) that also has its own gateway in core gets a dashed violet
	// line instead of a second solid one - the solid backbone bus already
	// draws its own line into that same panel, so retracing it with an
	// identical line reads as a stray duplicate; styled differently, both
	// read as what they are: "the usual gateway path" and "also reachable
	// through this same pivot, no extra hop needed".
	coreSubnets := map[string]bool{}
	for _, h := range core {
		coreSubnets[subnetOf(h, selfSubnet)] = true
	}
	pivotTargets := map[string]bool{}
	if pivotMatchFound {
		pivotTargets[pivotMatchSubnet] = true
	}
	if opt.PivotChain != nil {
		for _, n := range opt.PivotChain.Networks {
			pivotTargets[n] = true
		}
	}
	if hasPivotAnchor && len(pivotTargets) > 0 {
		for _, p := range panels {
			if !pivotTargets[p.key] {
				continue
			}
			viaOwnGateway := p.key != pivotMatchSubnet && coreSubnets[p.key]
			tx, ty := p.x+p.w/2, p.y
			if viaOwnGateway {
				// This subnet already has its own gateway wired in by the
				// dashed gwlink lines above - a second line sharing the
				// breadcrumb's own vertical column (like the primary
				// connector below) would start right on top of it and read
				// as one path splitting oddly rather than two separate
				// ones. Starting from the pivot node's right edge instead
				// keeps it a plain, normal-style line (same as every other
				// connector - no reason to dash it) while visibly departing
				// from a different point than the real matched-host hop.
				c.Polyline([]pt{
					{pivotRightAnchor.X, pivotRightAnchor.Y},
					{tx, pivotRightAnchor.Y},
					{tx, ty},
				}, 2.4, colL2)
				continue
			}
			bend := bbY
			if bend <= pivotAnchor.Y || bend >= ty {
				bend = (pivotAnchor.Y + ty) / 2
			}
			c.Polyline([]pt{
				{pivotAnchor.X, pivotAnchor.Y},
				{pivotAnchor.X, bend},
				{tx, bend},
				{tx, ty},
			}, 2.4, colL2)
		}
	}
	// legend
	legendX := W - margin - legendBoxW
	drawLegend(c, f, legendKinds, legendLineItems, legendX, int(y)+10, legendBoxW, legendH, legendIconsPerRow)

	out, err := os.Create(path)
	if err != nil {
		return err
	}
	defer out.Close()
	enc := png.Encoder{CompressionLevel: png.BestSpeed}
	return enc.Encode(out, Upscale(c.Img, 2))
}

func drawLinkLine(c *Canvas, x1, y1, x2, y2 float64, kind string) {
	col := map[string]rgb{"lldp": colLLDP, "route": colRoute, "gateway": colInet}[kind]
	if col == (rgb{}) {
		col = colL2
	}
	if kind == "route" || kind == "gwlink" {
		c.Dashed(x1, y1, x2, y2, 2.4, 9, 6, col)
	} else {
		c.Line(x1, y1, x2, y2, 2.4, col)
	}
}

// ---- panels ------------------------------------------------------------------

func buildPanel(key string, hs []*model.Host, l2 map[string]map[string]bool, links []model.Link, f *Fonts) *panel {
	p := &panel{key: key, nHosts: len(hs)}
	sort.Slice(hs, func(i, j int) bool {
		a, b := hostIP(hs[i]), hostIP(hs[j])
		if a.IsValid() && b.IsValid() {
			return a.Less(b)
		}
		if a.IsValid() != b.IsValid() {
			return a.IsValid()
		}
		return hs[i].ID < hs[j].ID
	})
	var heads, rest []*model.Host
	for _, h := range hs {
		if isInfra(h) {
			heads = append(heads, h)
		} else {
			rest = append(rest, h)
		}
	}
	// hasHead: whether we actually found a switch/AP (via LLDP/CDP/SNMP) to
	// hang the rest off of. Without one, the "bus" scaffolding (rail +
	// stems down to each host) has nothing real to represent - it's not
	// wiring, just empty brackets - so we skip drawing it entirely and let
	// the hosts sit in a plain grid instead. This is the common case over
	// -socks5 (SNMP/LLDP are always skipped there, so there's never a head).
	hasHead := len(heads) > 0
	type section struct {
		head  *model.Host
		hosts []*model.Host
	}
	var secs []*section
	assigned := map[string]bool{}
	for _, hd := range heads {
		s := &section{head: hd}
		for _, h := range rest {
			if !assigned[h.ID] && l2[hd.ID][h.ID] {
				s.hosts = append(s.hosts, h)
				assigned[h.ID] = true
			}
		}
		secs = append(secs, s)
	}
	var loose []*model.Host
	for _, h := range rest {
		if !assigned[h.ID] {
			loose = append(loose, h)
		}
	}
	if len(loose) > 0 || len(secs) == 0 {
		secs = append(secs, &section{hosts: loose})
	}
	n := len(rest)
	cols := int(math.Ceil(math.Sqrt(float64(n)) * 1.4))
	if cols < 3 {
		cols = 3
	}
	if cols > 8 {
		cols = 8
	}
	maxInner := float64(cols*cellW) * 1.6
	// place sections in rows
	type srow struct {
		secs []*section
		w, h float64
	}
	secW := func(s *section) float64 {
		c := cols
		if len(s.hosts) < c {
			c = len(s.hosts)
		}
		if c < 1 {
			c = 1
		}
		return float64(c * cellW)
	}
	secH := func(s *section) float64 {
		rows := 0
		if len(s.hosts) > 0 {
			c := int(secW(s)) / cellW
			rows = (len(s.hosts) + c - 1) / c
		}
		h := float64(rows * cellH)
		if s.head != nil {
			h += cellH
		}
		if s.head == nil && rows > 0 {
			h += 14
		}
		return h
	}
	var rows []*srow
	cr := &srow{}
	for _, s := range secs {
		w := secW(s)
		if len(cr.secs) > 0 && cr.w+secGap+w > maxInner {
			rows = append(rows, cr)
			cr = &srow{}
		}
		if len(cr.secs) > 0 {
			cr.w += secGap
		}
		cr.w += w
		cr.secs = append(cr.secs, s)
		cr.h = math.Max(cr.h, secH(s))
	}
	rows = append(rows, cr)
	innerW := 0.0
	for _, r := range rows {
		innerW = math.Max(innerW, r.w)
	}
	idx := map[string]int{}
	oy := float64(headerH + 30)
	cw := (innerW + 2*panelPad) / 2 // panel centre before any title-driven widening
	const gutter = 6.0
	firstRailY, lastRailY := 0.0, 0.0
	for ri, r := range rows {
		ox := panelPad + (innerW-r.w)/2
		railY := oy - 8
		if ri == 0 {
			firstRailY = railY
		}
		lastRailY = railY
		var anchors []float64
		for _, s := range r.secs {
			w := secW(s)
			c := int(w) / cellW
			sx := ox
			ty := oy
			stemX := sx + 3
			anchor := stemX
			if s.head != nil {
				p.items = append(p.items, placed{s.head, sx + w/2, oy + 34})
				idx[s.head.ID] = len(p.items) - 1
				ty = oy + cellH
				anchor = sx + w/2
			} else if len(s.hosts) > 0 {
				ty = oy + 14
			}
			anchors = append(anchors, anchor)
			p.buses = append(p.buses, bus{anchor, railY, anchor, oy})
			firstBusY, lastBus := 0.0, 0.0
			for i, h := range s.hosts {
				rr, cc := i/c, i%c
				rowN := c
				if (rr+1)*c > len(s.hosts) {
					rowN = len(s.hosts) - rr*c
				}
				rowW := float64(rowN * cellW)
				x := sx + (w-rowW)/2 + float64(cc*cellW) + cellW/2
				top := ty + float64(rr*cellH)
				p.items = append(p.items, placed{h, x, top + 34})
				busY := top + 4
				if cc == 0 {
					lastX := x + float64(rowN-1)*cellW
					if rr == 0 && s.head != nil && sx+w/2 > lastX {
						lastX = sx + w/2
					}
					p.buses = append(p.buses, bus{stemX, busY, lastX, busY})
					if firstBusY == 0 {
						firstBusY = busY
					}
					lastBus = busY
				}
				p.buses = append(p.buses, bus{x, busY, x, top + 34 - iconSz/2 - 2})
			}
			if len(s.hosts) > 0 {
				if s.head != nil {
					p.buses = append(p.buses, bus{anchor, oy + cellH - 18, anchor, firstBusY})
				}
				p.buses = append(p.buses, bus{stemX, firstBusY, stemX, lastBus})
			}
			ox += w + secGap
		}
		lo, hi := anchors[0], anchors[0]
		for _, a := range anchors {
			lo, hi = math.Min(lo, a), math.Max(hi, a)
		}
		if ri == 0 {
			lo, hi = math.Min(lo, cw), math.Max(hi, cw)
			p.buses = append(p.buses, bus{cw, headerH, cw, railY})
		} else {
			lo = gutter
		}
		p.buses = append(p.buses, bus{lo, railY, hi, railY})
		oy += r.h + 14
	}
	if lastRailY > firstRailY {
		p.buses = append(p.buses, bus{gutter, firstRailY, gutter, lastRailY})
	}
	// switch<->switch links inside this panel
	for _, l := range links {
		if l.Kind == "l2" || l.Kind == "lldp" {
			a, aok := idx[l.A]
			b, bok := idx[l.B]
			if aok && bok {
				p.headLinks = append(p.headLinks, [2]int{a, b})
			}
		}
	}
	p.w = math.Max(innerW+2*panelPad, float64(textW(f.Head, key))+120)
	p.h = oy + panelPad - 4
	// centre content horizontally if the title forced a wider panel
	if shift := (p.w - (innerW + 2*panelPad)) / 2; shift > 0 {
		for i := range p.items {
			p.items[i].cx += shift
		}
		for i := range p.buses {
			p.buses[i].x1 += shift
			p.buses[i].x2 += shift
		}
	}
	p.title = key
	if !hasHead {
		// No real switch/AP was found to justify the wiring scaffolding -
		// drawing it anyway just looks like floating brackets that connect
		// to nothing (that's the "no tiene mucho sentido" bug report).
		p.buses = nil
	}
	return p
}

func drawPanel(c *Canvas, f *Fonts, p *panel, opt Options) {
	// Back to the borderless drop-shadow card look (RRectCard) - the only
	// thing actually wanted was square corners instead of rounded ones, so
	// radius is 0 here, not the border-stroke version this briefly became.
	c.RRectCard(p.x, p.y, p.w, p.h, 0, colPanel)
	c.Rect(p.x, p.y, p.w, headerH, hex(0xcbd5e1)) // darker header grey, was 0xe2e8f0
	c.Text(f.Head, p.x+panelPad, p.y+headerH-14, p.title, colText, 0)
	c.Text(f.Small, p.x+p.w-panelPad, p.y+headerH-14, fmt.Sprintf("%d devices", p.nHosts), colMuted, 2)
	c.Circle(p.x+p.w/2, p.y, 5, colL2)
	for _, b := range p.buses {
		c.Line(p.x+b.x1, p.y+b.y1, p.x+b.x2, p.y+b.y2, 1.8, colFaint)
	}
	for _, hl := range p.headLinks {
		a, b := p.items[hl[0]], p.items[hl[1]]
		if math.Abs(a.cy-b.cy) < 1 {
			c.Line(p.x+a.cx, p.y+a.cy, p.x+b.cx, p.y+b.cy, 2.2, colLLDP)
		} else { // different rows: route around the left edge of the panel
			ax, bx := p.x+a.cx-iconSz/2-3, p.x+b.cx-iconSz/2-3
			c.Polyline([]pt{{ax, p.y + a.cy}, {p.x + 8, p.y + a.cy}, {p.x + 8, p.y + b.cy}, {bx, p.y + b.cy}}, 2.2, colLLDP)
		}
	}
	for _, it := range p.items {
		drawHost(c, f, it.h, p.x+it.cx, p.y+it.cy, opt)
	}
}

// drawPivotBadge draws a small elongated "PIVOT" pill above a host icon -
// the host matched to the breadcrumb's pivot box (see PivotHop.MatchedHostID)
// keeps its normal spot and icon in its subnet panel (it's a real device,
// counted like any other), this just marks which one it is so it doesn't
// look like an unrelated, unlabeled duplicate of the breadcrumb node above.
func drawPivotBadge(c *Canvas, f *Fonts, cx, cy float64) {
	w, h := 62.0, 17.0
	x, y := cx-w/2, cy-iconSz/2-h-6
	c.RRect(x, y, w, h, h/2, colAccent)
	c.Text(f.Tiny, cx, y+h-5, "PIVOT", cWhite, 1)
}

func drawHost(c *Canvas, f *Fonts, h *model.Host, cx, cy float64, opt Options) {
	old := c.alpha
	if !h.Confirmed {
		c.alpha = 0.4
	}
	kind := IconKind(h.Type, h.OS)
	DrawIcon(c, f, kind, cx, cy, iconSz)
	switch kind {
	case "win", "unix", "mac", "pc", "internet", "unknown":
		// these icons already show the OS (or have none to show)
	default:
		DrawOSBadge(c, f, h.OS, cx, cy, iconSz)
	}
	if opt.PivotChain != nil && opt.PivotChain.Intermediate != nil && opt.PivotChain.Intermediate.MatchedHostID == h.ID {
		drawPivotBadge(c, f, cx, cy)
	}
	ip := h.PrimaryIP()
	name := h.DisplayName()
	l1, l2 := name, ip
	if name == "" {
		l1, l2 = ip, ""
	}
	if l1 == "" {
		l1 = h.MAC
		l2 = ""
	}
	if l2 == "" && ip != "" && h.MAC != "" && name == "" {
		l2 = h.MAC
	}
	l3 := h.Vendor
	if h.OSDetail != "" && !strings.HasPrefix(h.OSDetail, "dhcp-vendor") {
		l3 = h.OSDetail
	}
	// Domain gets its own line rather than living inside l3 as "Windows
	// (DOMAIN)" - a plain "Windows" label plus the domain spelled out
	// underneath reads faster than one long parenthetical.
	l4 := h.Domain
	if opt.ShowPorts {
		var ps []string
		for _, p := range h.Ports {
			if p.State == "open" {
				ps = append(ps, strconv.Itoa(p.Port))
			}
		}
		sort.Strings(ps)
		if len(ps) > 0 {
			l3 = "ports " + strings.Join(ps, ",")
			l4 = ""
		}
	}
	if l3 == "Randomized MAC" {
		l3 = "private MAC"
	}
	if !h.Confirmed {
		l3 = "not seen alive"
		l4 = ""
	}
	ty := cy + iconSz/2 + 16
	nameLines := wrapName(f.Bold, l1, cellW-10)
	for _, nl := range nameLines {
		c.Text(f.Bold, cx, ty, nl, colText, 1)
		ty += 14
	}
	if l2 != "" {
		c.Text(f.Reg, cx, ty, fit(f.Reg, l2, cellW-10), colMuted, 1)
		ty += 13
	}
	if l3 != "" {
		c.Text(f.Tiny, cx, ty, fit(f.Tiny, l3, cellW-8), colFaint, 1)
		ty += 12
	}
	if l4 != "" {
		c.Text(f.Tiny, cx, ty, fit(f.Tiny, l4, cellW-8), colFaint, 1)
	}
	switch {
	case h.Self:
		badge(c, f, cx+iconSz/2-6, cy-iconSz/2+2, "YOU", hex(0x16a34a))
	case h.Gateway:
		badge(c, f, cx+iconSz/2-6, cy-iconSz/2+2, "GW", hex(0xdc2626))
		// A domain controller's marker is the small gold diamond baked into the
		// icon itself (icons.go's "dc" case) - no separate corner badge here,
		// that turned out to look worse, not clearer.
	}
	c.alpha = old
}

func badge(c *Canvas, f *Fonts, x, y float64, s string, col rgb) {
	w := float64(textW(f.Tiny, s)) + 10
	c.RRect(x-1, y-1, w+2, 17, 8.5, cWhite)
	c.RRect(x, y, w, 15, 7.5, col)
	c.Text(f.Tiny, x+w/2, y+11.5, s, cWhite, 1)
}

// ---- legend ----------------------------------------------------------------------

var legendNames = []struct{ kind, label string }{
	{"win", "Windows"}, {"unix", "Linux / Unix"}, {"mac", "Apple"}, {"pc", "Workstation"}, {"server", "Server"},
	{"dc", "Domain controller"},
	{"router", "Router"}, {"firewall", "Firewall"}, {"switch", "Switch / network"}, {"ap", "Access point"},
	{"printer", "Printer"}, {"camera", "Camera"}, {"phone", "Phone / mobile"}, {"vm", "Virtual machine"},
	{"iot", "IoT"}, {"unknown", "Unknown"},
}

// legendItem is one row of the icon legend: an icon kind, optionally paired
// with an OS (for kinds that get a corner OS badge in the diagram itself -
// see drawHost's badge-skip list below), and the label to print next to it.
type legendItem struct{ kind, os, label string }

// legendBadgeKind mirrors drawHost's switch deciding which icon kinds get a
// DrawOSBadge corner badge ("win/unix/mac/pc/internet/unknown" already show
// the OS directly, or have none to show). Keep this in sync with that list.
func legendBadgeKind(kind string) bool {
	switch kind {
	case "win", "unix", "mac", "pc", "internet", "unknown":
		return false
	default:
		return true
	}
}

var legendOSLabel = map[string]string{
	"windows": "Windows", "linux": "Linux", "unix": "Unix", "macos": "macOS", "ios": "iOS",
}

// legendOSOrder fixes the OS-variant order within a kind: the plain (no OS)
// row first, if present, then each OS in this order.
var legendOSOrder = []string{"", "windows", "linux", "unix", "macos", "ios"}

// legendFor collects the distinct (icon kind, OS) combinations actually
// present among hosts and returns one legendItem per combination, in
// legendNames order. For a badge-eligible kind (e.g. "server"), a Linux
// server and a Windows server get separate rows - "Server (Linux)" /
// "Server (Windows)" - matching the OS badge each one actually shows in the
// diagram, rather than one bare "Server" row that hides which OS is there.
func legendFor(hosts []*model.Host) []legendItem {
	label := map[string]string{}
	for _, n := range legendNames {
		label[n.kind] = n.label
	}
	type key struct{ kind, os string }
	seen := map[key]bool{}
	for _, h := range hosts {
		k := IconKind(h.Type, h.OS)
		osKey := ""
		if legendBadgeKind(k) {
			if _, ok := legendOSLabel[h.OS]; ok {
				osKey = h.OS
			}
		}
		seen[key{k, osKey}] = true
	}
	var out []legendItem
	for _, n := range legendNames {
		for _, osv := range legendOSOrder {
			if !seen[key{n.kind, osv}] {
				continue
			}
			lbl := n.label
			if osv != "" {
				lbl = n.label + " (" + legendOSLabel[osv] + ")"
			}
			out = append(out, legendItem{n.kind, osv, lbl})
		}
	}
	return out
}

// drawLegend renders a compact, self-contained card anchored to a corner
// (bottom-right of the canvas, see its caller) rather than a full-width
// strip, with an accent-colored header and icon labels stacked in a narrow
// grid so it reads as a distinct "key", not another row of the diagram.
type legendLineItem struct{ kind, label string }

// allLineStyles is the full catalog of line-type legend entries; drawLegend
// is given only the subset of these actually present in the diagram (see
// the usedLinkKind filter where legendLineItems is built in PNG), so the
// legend never lists a line style the reader can't find anywhere on the
// page.
var allLineStyles = []legendLineItem{
	{"l2", "switch port (L2)"}, {"lldp", "LLDP / CDP neighbour"},
	{"route", "routed hop"}, {"gateway", "internet uplink"},
	{"gwlink", "gateway's own subnet"},
}

func drawLegend(c *Canvas, f *Fonts, items []legendItem, lineItems []legendLineItem, x, y, w, h, iconsPerRow int) {
	fx, fy, fw, fh := float64(x), float64(y), float64(w), float64(h)
	// Back to the same borderless drop-shadow card as the subnet panels,
	// just with square corners instead of rounded - matches drawPanel.
	c.RRectCard(fx, fy, fw, fh, 0, colPanel)
	c.Text(f.Head, fx+20, fy+30, "Legend", colText, 0)
	c.Line(fx+20, fy+42, fx+fw-16, fy+42, 1, colPanelBd)

	cellW := (int(fw) - 32) / iconsPerRow
	cx, cy := fx+20, fy+42+30
	col := 0
	for _, it := range items {
		if col >= iconsPerRow {
			col = 0
			cx = fx + 20
			cy += 38
		}
		DrawIcon(c, f, it.kind, cx+16, cy, 28)
		if it.os != "" {
			DrawOSBadge(c, f, it.os, cx+16, cy, 28)
		}
		c.Text(f.Small, cx+34, cy+5, fit(f.Small, it.label, cellW-38), colText, 0)
		cx += float64(cellW)
		col++
	}
	cy += 30

	if len(lineItems) > 0 {
		c.Line(fx+20, cy, fx+fw-16, cy, 1, colPanelBd)
		cy += 20
		for _, it := range lineItems {
			drawLinkLine(c, fx+20, cy, fx+54, cy, it.kind)
			c.Text(f.Small, fx+62, cy+4, it.label, colMuted, 0)
			cy += 24
		}
	}
	cy += 10
	c.Text(f.Tiny, fx+20, cy, "generated by topnet · author: z1rov", colFaint, 0)
	c.Text(f.Tiny, fx+20, cy+14, "faded = DNS/DHCP only, never seen alive", colFaint, 0)
}

// drawPivotChain draws a small breadcrumb row under the title showing the
// SOCKS5 pivot path: you -> the proxy you tunnel through -> the network you
// actually scanned. Only called when the scan ran with -socks5, so the
// diagram never silently implies a direct on-link view when it wasn't one.
// Deliberately plain: a muted label plus a bold value per hop, joined by a
// thin neutral arrow - no boxes, no borders, no color-coded chips. That
// read as a noisy toolbar; the point here is to state the path, not
// decorate it.
// pivotIconSz matches iconSz (the subnet-panel grid icon size) so the
// breadcrumb's You/pivot nodes read as the same scale as every other icon
// in the diagram instead of a smaller, separate row. PNG's layout pass
// reserves space for this row (see "y += ..." where pivotY is set) and
// must stay in sync with how tall drawPivotChain actually renders.
const pivotIconSz = iconSz

// drawPivotChain draws the -socks5 pivot path as a small row of icon nodes
// (You -> [intermediate pivot box] -> Target) joined by thin neutral
// arrows, each optionally captioned (e.g. "SOCKS5"). Plain on purpose: no
// boxes, no borders, no color-coded chips - just icons and labels, the
// same visual language as the rest of the diagram.
// drawPivotChain draws the breadcrumb and returns the bottom-centre point of
// the intermediate pivot-host node (for PNG to draw a connecting line down
// to that same host's icon in its subnet panel, when MatchedHostID is set)
// and whether there was an intermediate node at all.
func drawPivotChain(c *Canvas, f *Fonts, x, y int, pc *PivotChain, target string) (pt, pt, bool) {
	type node struct {
		kind  string
		os    string // for the corner OS badge, same as any other icon - "" means no badge
		title string
		lines []string
	}
	nodes := []node{{"hacker", "", "Attacker machine", []string{pc.SelfIP}}}
	var arrowLabels []string
	hasIntermediate := pc.Intermediate != nil
	matched := hasIntermediate && pc.Intermediate.MatchedHostID != ""
	if pc.Intermediate != nil {
		h := pc.Intermediate
		title := h.Label
		if title == "" {
			// No matched host to name it after - show the bare IP rather
			// than a vague "Pivot host" placeholder, when there's an IP at
			// all to show.
			switch {
			case h.FarIP != "":
				title = h.FarIP
			case h.NearIP != "":
				title = h.NearIP
			default:
				title = "Pivot host"
			}
		}
		// One line, no "(your side)"/"(target side)" labels - near -> far
		// reads the same way the breadcrumb itself does (you -> pivot ->
		// target), and it's the pair of addresses the two lines either
		// side of this node actually represent.
		var lines []string
		switch {
		case h.NearIP != "" && h.FarIP != "":
			lines = append(lines, h.NearIP+" → "+h.FarIP)
		case h.NearIP != "":
			lines = append(lines, h.NearIP)
		case h.FarIP != "":
			lines = append(lines, h.FarIP)
		}
		if matched && h.MatchedDomain != "" {
			lines = append(lines, h.MatchedDomain)
		}
		kind := "router"
		os := ""
		if matched && h.MatchedIconKind != "" {
			kind = h.MatchedIconKind // it's literally that machine - draw it as itself
			os = h.MatchedOS
		}
		nodes = append(nodes, node{kind, os, title, lines})
		if matched {
			// No separate "Target" node: the pivot box IS the door into the
			// target network, and PNG draws one arrow straight from here
			// down to this same host in its subnet panel - a generic
			// "Target" box next to it would just be saying that twice.
			arrowLabels = []string{"SOCKS5"}
		} else {
			arrowLabels = []string{"SOCKS5", ""}
		}
	} else {
		arrowLabels = []string{"SOCKS5: " + pc.ProxyAddr}
	}
	if !matched {
		nodes = append(nodes, node{"subnet", "", "Target", []string{target}})
	}

	fx, fy := float64(x), float64(y)
	iconCY := fy + pivotIconSz/2
	const colW = 190.0
	cx := fx + pivotIconSz/2 + 8
	centers := make([]float64, len(nodes))
	var intermediateAnchor pt
	for i, n := range nodes {
		centers[i] = cx
		DrawIcon(c, f, n.kind, cx, iconCY, pivotIconSz)
		switch n.kind {
		case "win", "unix", "mac", "pc", "hacker", "internet", "unknown", "subnet":
			// these icons already show the OS (or have none to show) - same
			// list drawHost uses, "hacker"/"subnet" added since those two
			// only exist in this breadcrumb row.
		default:
			if n.os != "" {
				DrawOSBadge(c, f, n.os, cx, iconCY, pivotIconSz)
			}
		}
		ty := iconCY + pivotIconSz/2 + 16
		for _, tl := range wrapName(f.Bold, n.title, int(colW)-20) {
			c.Text(f.Bold, cx, ty, tl, colText, 1)
			ty += 14
		}
		for _, l := range n.lines {
			c.Text(f.Tiny, cx, ty, fit(f.Tiny, l, int(colW)-20), colMuted, 1)
			ty += 12
		}
		if hasIntermediate && i == 1 {
			// Start the connecting line below this node's full label block
			// (title + address lines), not just below its icon - otherwise
			// it cuts straight through its own IP labels on the way down.
			intermediateAnchor = pt{X: cx, Y: ty + 4}
		}
		cx += colW
	}
	for i := 0; i < len(centers)-1; i++ {
		// Plain line, same color/weight as the pivot-to-panel connector
		// below it (colL2, 2.4px) - no arrowhead, no dashing. Two different
		// line styles back to back for what's really one continuous path
		// (you -> pivot -> target network) read as two different kinds of
		// connection when they're not.
		x1, x2 := centers[i]+pivotIconSz/2+4, centers[i+1]-pivotIconSz/2-4
		c.Line(x1, iconCY, x2, iconCY, 2.4, colL2)
		if i < len(arrowLabels) && arrowLabels[i] != "" {
			c.Text(f.Tiny, (x1+x2)/2, iconCY-10, arrowLabels[i], colFaint, 1)
		}
	}
	var rightAnchor pt
	if hasIntermediate {
		rightAnchor = pt{X: centers[1] + pivotIconSz/2, Y: iconCY}
	}
	return intermediateAnchor, rightAnchor, hasIntermediate
}
