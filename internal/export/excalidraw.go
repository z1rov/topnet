// Excalidraw writes the topology as an .excalidraw scene - plain rectangles
// and text, no raster images or custom icon art. An earlier attempt at this
// embedded real icon PNGs as Excalidraw "image" elements; it looked fine in
// a custom preview script but rendered badly in the real app, so this
// version deliberately sticks to the opposite extreme: everything is a
// plain box with a label, laid out in the same left-to-right column flow
// (You -> Pivot -> Internet -> gateway(s) -> one panel per subnet) already
// used by the Canvas exporter before it, just serialized as an Excalidraw
// scene instead of a JSON Canvas file.
//
// Each subnet panel is grouped around a folder of the same name - <output
// dir>/<subnet-slug>/ (e.g. 172-16-8-0/, just the network address, no
// mask) - holding that subnet's own hosts/<slug>.md files. Every host box
// carries an Obsidian wikilink (via the element's own "link" field) to its
// own <subnet-slug>/<slug>.md, and each panel leads with a "Summary" box
// linking to Summary.md - one plain-text notes/creds page for the whole
// engagement, sitting at the top level of the output directory, created once
// and never overwritten by a later scan, so it's safe to fill in by hand as
// the engagement goes on.
//
// Note on clicking: Excalidraw only ever shows a small link icon in a
// linked element's corner as the click target - that's the app's own UX
// for every linked shape, not something a generated file can change (this
// is one of the few things Obsidian's native Canvas format did do
// natively, by making the whole box an embed rather than a link).
package export

import (
	"encoding/json"
	"math/rand"
	"os"
	"sort"
	"strings"

	"topnet/internal/model"
)

// PivotSummary is the minimal pivot-chain description the diagram exporter
// needs.
type PivotSummary struct {
	SelfIP    string
	ProxyAddr string
	Label     string // the intermediate pivot box's own label, if any
	NearIP    string
	FarIP     string
	// MatchedHostID is the ID of the scanned host this pivot was matched
	// to (see cmd/topnet's IP-based auto-match), if any - you're already
	// tunnelling through it, so Markdown() pre-ticks "User-level access"
	// on its page the first time it's written.
	MatchedHostID string
}

// exEl covers every Excalidraw element field this generator ever sets -
// rectangle, text and arrow/line - across all of them with omitempty, so
// each helper below only has to fill in what that element type actually
// uses.
type exRoundness struct {
	Type int `json:"type"`
}

type exEl struct {
	ID              string        `json:"id"`
	Type            string        `json:"type"`
	X               float64       `json:"x"`
	Y               float64       `json:"y"`
	Width           float64       `json:"width"`
	Height          float64       `json:"height"`
	Angle           float64       `json:"angle"`
	StrokeColor     string        `json:"strokeColor"`
	BackgroundColor string        `json:"backgroundColor"`
	FillStyle       string        `json:"fillStyle"`
	StrokeWidth     int           `json:"strokeWidth"`
	StrokeStyle     string        `json:"strokeStyle"`
	Roughness       int           `json:"roughness"`
	Opacity         int           `json:"opacity"`
	GroupIds        []string      `json:"groupIds"`
	FrameID         *string       `json:"frameId"`
	Roundness       *exRoundness  `json:"roundness"`
	Seed            int           `json:"seed"`
	Version         int           `json:"version"`
	VersionNonce    int           `json:"versionNonce"`
	IsDeleted       bool          `json:"isDeleted"`
	BoundElements   []interface{} `json:"boundElements"`
	Updated         int64         `json:"updated"`
	Link            *string       `json:"link"`
	Locked          bool          `json:"locked"`

	// text
	FontSize     float64 `json:"fontSize,omitempty"`
	FontFamily   int     `json:"fontFamily,omitempty"`
	Text         string  `json:"text,omitempty"`
	TextAlign    string  `json:"textAlign,omitempty"`
	VerticalAlgn string  `json:"verticalAlign,omitempty"`
	Baseline     float64 `json:"baseline,omitempty"`
	ContainerID  *string `json:"containerId,omitempty"`
	OriginalText string  `json:"originalText,omitempty"`
	LineHeight   float64 `json:"lineHeight,omitempty"`

	// arrow/line
	Points         [][2]float64 `json:"points,omitempty"`
	StartArrowhead *string      `json:"startArrowhead,omitempty"`
	EndArrowhead   *string      `json:"endArrowhead,omitempty"`
}

type exScene struct {
	Type          string                 `json:"type"`
	Version       int                    `json:"version"`
	Source        string                 `json:"source"`
	Elements      []exEl                 `json:"elements"`
	AppState      map[string]interface{} `json:"appState"`
	Files         map[string]interface{} `json:"files"`
}

// Layout constants - same values as the earlier Canvas exporter used, so
// the same mental model (and the same already-verified no-overlap layout)
// carries over.
const (
	exSingleW = 240.0
	exSingleH = 80.0
	exHostW   = 260.0
	exHostH   = 70.0
	exRowGap  = 20.0
	exRowH    = exHostH + exRowGap
	exColGap  = 110.0
	exGrpPadX = 40.0
	exGrpTop  = 70.0
	exGrpBot  = 25.0
)

type exBuilder struct {
	elements []exEl
	x        float64
	n        int
	rng      *rand.Rand
}

func newExBuilder() *exBuilder {
	return &exBuilder{rng: rand.New(rand.NewSource(1))}
}

func (b *exBuilder) nextID(prefix string) string {
	b.n++
	return prefix + "_" + itoa(b.n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func strp(s string) *string { return &s }

func (b *exBuilder) rect(x, y, w, h float64, strokeColor string, groupID string) exEl {
	var groups []string
	if groupID != "" {
		groups = []string{groupID}
	}
	return exEl{
		ID: b.nextID("el"), Type: "rectangle", X: x, Y: y, Width: w, Height: h,
		StrokeColor: strokeColor, BackgroundColor: "transparent", FillStyle: "solid",
		StrokeWidth: 2, StrokeStyle: "solid", Roughness: 0, Opacity: 100,
		GroupIds: groups, Seed: b.rng.Int(), Version: 1, VersionNonce: b.rng.Int(),
		Updated: 1700000000000,
	}
}

// text creates a standalone (unbound) text element - only used for the
// small floating labels on top of arrows, where there's no container to
// center inside.
func (b *exBuilder) text(x, y, w, h float64, content, color, link, groupID string) exEl {
	var groups []string
	if groupID != "" {
		groups = []string{groupID}
	}
	var linkP *string
	if link != "" {
		linkP = strp(link)
	}
	return exEl{
		ID: b.nextID("el"), Type: "text", X: x, Y: y, Width: w, Height: h,
		StrokeColor: color, BackgroundColor: "transparent", FillStyle: "solid",
		StrokeWidth: 2, StrokeStyle: "solid", Roughness: 0, Opacity: 100,
		GroupIds: groups, Seed: b.rng.Int(), Version: 1, VersionNonce: b.rng.Int(),
		Updated: 1700000000000, Link: linkP,
		FontSize: 15, FontFamily: 2, Text: content, OriginalText: content,
		TextAlign: "center", VerticalAlgn: "middle", Baseline: 18, LineHeight: 1.25,
	}
}

// box creates a rectangle with its label *bound* to it (containerId on the
// text, boundElements on the rectangle) rather than just a freestanding
// text element placed at matching coordinates. This matters: Excalidraw
// only auto-centers a label inside a box when the two are actually bound
// together - giving an independent text element the same x/y/width/height
// as the rectangle does NOT center it, because standalone text is drawn
// from its own top-left corner using its natural font metrics, ignoring
// the width/height we hand it. (An earlier version of this file did exactly
// that, and the text came out uncentered and spilling past the box edges
// in the real app - this is the fix.) The "link" lives on the rectangle,
// since with bound text the box behaves as one clickable unit.
func (b *exBuilder) box(x, y, w, h float64, strokeColor, textColor, content, link, groupID string) exEl {
	var groups []string
	if groupID != "" {
		groups = []string{groupID}
	}
	var linkP *string
	if link != "" {
		linkP = strp(link)
	}
	rectID := b.nextID("el")
	textID := b.nextID("el")
	pad := 8.0
	rectEl := exEl{
		ID: rectID, Type: "rectangle", X: x, Y: y, Width: w, Height: h,
		StrokeColor: strokeColor, BackgroundColor: "transparent", FillStyle: "solid",
		StrokeWidth: 2, StrokeStyle: "solid", Roughness: 0, Opacity: 100,
		GroupIds: groups, Seed: b.rng.Int(), Version: 1, VersionNonce: b.rng.Int(),
		Updated: 1700000000000, Link: linkP,
		BoundElements: []interface{}{map[string]interface{}{"id": textID, "type": "text"}},
	}
	textEl := exEl{
		ID: textID, Type: "text", X: x + pad, Y: y + pad, Width: w - 2*pad, Height: h - 2*pad,
		StrokeColor: textColor, BackgroundColor: "transparent", FillStyle: "solid",
		StrokeWidth: 2, StrokeStyle: "solid", Roughness: 0, Opacity: 100,
		GroupIds: groups, Seed: b.rng.Int(), Version: 1, VersionNonce: b.rng.Int(),
		Updated: 1700000000000,
		FontSize: 15, FontFamily: 2, Text: content, OriginalText: content,
		TextAlign: "center", VerticalAlgn: "middle", Baseline: 18, LineHeight: 1.25,
		ContainerID: strp(rectID),
	}
	b.elements = append(b.elements, rectEl, textEl)
	return rectEl
}

func (b *exBuilder) arrow(x1, y1, x2, y2 float64, color, label string) []exEl {
	dx, dy := x2-x1, y2-y1
	w, h := dx, dy
	if w < 0 {
		w = -w
	}
	if h < 0 {
		h = -h
	}
	arrowID := b.nextID("el")
	arr := exEl{
		ID: arrowID, Type: "arrow", X: x1, Y: y1, Width: w, Height: h,
		StrokeColor: "#64748b", BackgroundColor: "transparent", FillStyle: "solid",
		StrokeWidth: 2, StrokeStyle: "solid", Roughness: 0, Opacity: 100,
		GroupIds: nil, Seed: b.rng.Int(), Version: 1, VersionNonce: b.rng.Int(),
		Updated: 1700000000000,
		Points:  [][2]float64{{0, 0}, {dx, dy}}, EndArrowhead: strp("triangle"),
	}
	els := []exEl{arr}
	if label != "" {
		mx, my := (x1+x2)/2, (y1+y2)/2
		els = append(els, b.text(mx-60, my-12, 120, 24, label, "#334155", "", ""))
	}
	return els
}

func exColorFor(kind string) string {
	switch kind {
	case "win", "pc":
		return "#2563eb"
	case "unix":
		return "#16a34a"
	case "mac":
		return "#64748b"
	case "dc":
		return "#b45309"
	case "server", "vm":
		return "#7c3aed"
	case "router", "network":
		return "#2563eb"
	case "firewall":
		return "#dc2626"
	case "switch", "ap":
		return "#0891b2"
	case "printer", "camera", "iot":
		return "#64748b"
	case "phone":
		return "#9333ea"
	default:
		return "#94a3b8"
	}
}

func hostIconKind(h *model.Host) string {
	// Mirrors render.IconKind's grouping without importing internal/render,
	// since this exporter deliberately draws no icons at all - only the
	// color-coding needs to agree with the rest of the toolchain.
	switch {
	case h.Type == "dc":
		return "dc"
	case h.Type == "router" || h.Type == "firewall" || h.Type == "switch" || h.Type == "ap":
		return h.Type
	case h.Type == "printer" || h.Type == "camera" || h.Type == "phone" || h.Type == "iot":
		return h.Type
	case h.Type == "vm" || h.Type == "server":
		return h.Type
	case h.OS == "windows":
		return "win"
	case h.OS == "linux":
		return "unix"
	case h.OS == "macos":
		return "mac"
	default:
		return "pc"
	}
}

func excalidrawHostLabel(h *model.Host) string {
	name := h.DisplayName()
	ip := h.PrimaryIP()
	switch {
	case name != "" && name != ip:
		if ip != "" {
			return name + "\n" + ip
		}
		return name
	case ip != "":
		return ip
	default:
		return h.ID
	}
}

func (b *exBuilder) addSingle(label, color string) (id string, cx, cy float64) {
	rectEl := b.box(b.x, 0, exSingleW, exSingleH, color, "#1e1e1e", label, "", "")
	cx, cy = b.x+exSingleW, exSingleH/2
	b.x += exSingleW + exColGap
	return rectEl.ID, cx, cy
}

func (b *exBuilder) addHostColumn(hosts []*model.Host, slugOf map[string]string) (ids []string, firstCY float64) {
	for i, h := range hosts {
		y := float64(i) * exRowH
		color := exColorFor(hostIconKind(h))
		link := "[[" + subnetSlugFor(h) + "/" + slugOf[h.ID] + "]]"
		rectEl := b.box(b.x, y, exHostW, exHostH, color, "#1e1e1e", excalidrawHostLabel(h), link, "")
		ids = append(ids, rectEl.ID)
		if i == 0 {
			firstCY = y + exHostH/2
		}
	}
	b.x += exHostW + exColGap
	return ids, firstCY
}

func subnetGroupHeightEx(n int) float64 {
	if n == 0 {
		return exGrpTop + exGrpBot
	}
	return exGrpTop + float64(n)*exRowH - exRowGap + exGrpBot
}

// addSubnetPanel draws one subnet as a labelled panel rectangle containing
// a leading "Summary" box (linked to the engagement's one Summary.md)
// followed by a vertical stack of host boxes, at a caller-chosen x/y.
// Returns the panel's own rectangle id and the vertical center to connect
// an incoming arrow to.
func (b *exBuilder) addSubnetPanel(x, y float64, label string, hosts []*model.Host, slugOf map[string]string) (panelID string, centerY float64) {
	gid := b.nextID("grp")
	n := len(hosts)
	w := exHostW + 2*exGrpPadX
	h := subnetGroupHeightEx(n)
	panel := b.rect(x, y, w, h, "#64748b", gid)
	b.elements = append(b.elements, panel)
	labelEl := b.text(x+exGrpPadX, y+10, w-2*exGrpPadX, 30, label, "#334155", "", gid)
	b.elements = append(b.elements, labelEl)

	hx := x + exGrpPadX
	for i, host := range hosts {
		hy := y + exGrpTop + float64(i)*exRowH
		color := exColorFor(hostIconKind(host))
		link := "[[" + subnetSlugFor(host) + "/" + slugOf[host.ID] + "]]"
		b.box(hx, hy, exHostW, exHostH, color, "#1e1e1e", excalidrawHostLabel(host), link, gid)
	}

	return panel.ID, y + h/2
}

// Excalidraw writes the topology as path (an .excalidraw scene).
func Excalidraw(snap *model.Snapshot, path string, pc *PivotSummary) error {
	b := newExBuilder()

	slug := slugger()
	slugOf := map[string]string{}
	for _, h := range snap.Hosts {
		slugOf[h.ID] = slug(hostSlugSeed(h))
	}

	var tipCX, tipCY float64
	haveTip := false

	// Summary.md is one file for the whole engagement, not per subnet - it
	// used to lead every subnet panel's own host list, which made it look
	// like a per-subnet page instead of the single shared notes/creds
	// scratchpad it actually is. Drawn once here, under the leftmost column
	// (Attacker machine when there's a pivot, otherwise wherever the layout
	// starts), outside every panel.
	summaryX := b.x
	b.box(summaryX, exSingleH+exRowGap, exSingleW, exHostH, "#0891b2", "#1e1e1e", "Summary", "[[Summary]]", "")

	if pc != nil {
		_, youCX, youCY := b.addSingle("Attacker machine\n"+pc.SelfIP, "#1e1e1e")

		label := pc.Label
		if label == "" {
			switch {
			case pc.FarIP != "":
				label = pc.FarIP
			case pc.NearIP != "":
				label = pc.NearIP
			default:
				label = "Pivot host"
			}
		}
		// Build the address line without repeating whatever's already
		// shown as the box's own label (Label commonly defaults to FarIP,
		// so printing "FarIP\nNearIP -> FarIP" would say the same IP twice).
		far := pc.FarIP
		if far == label {
			far = ""
		}
		near := pc.NearIP
		if near == label {
			near = ""
		}
		var addr string
		switch {
		case near != "" && far != "":
			addr = near + " -> " + far
		case near != "":
			addr = "via " + near
		case far != "":
			addr = far
		}
		pivotLabel := label
		if addr != "" {
			pivotLabel = label + "\n" + addr
		}
		_, pivotCX, pivotCY := b.addSingle(pivotLabel, "#7c3aed")
		b.elements = append(b.elements, b.arrow(youCX, youCY, pivotCX-exSingleW, pivotCY, "", "")...)
		tipCX, tipCY, haveTip = pivotCX, pivotCY, true
	}

	showNet := false
	for _, l := range snap.Links {
		if l.A == model.InternetID || l.B == model.InternetID {
			showNet = true
		}
	}
	if showNet {
		_, netCX, netCY := b.addSingle("Internet", "#e11d48")
		if haveTip {
			b.elements = append(b.elements, b.arrow(tipCX, tipCY, netCX-exSingleW, netCY, "", "")...)
		}
		tipCX, tipCY, haveTip = netCX, netCY, true
	}

	var core []*model.Host
	coreID := map[string]bool{}
	for _, h := range snap.Hosts {
		if h.Gateway {
			core = append(core, h)
			coreID[h.ID] = true
		}
	}
	sort.Slice(core, func(i, j int) bool { return core[i].PrimaryIP() < core[j].PrimaryIP() })

	coreColX := b.x
	if len(core) > 0 {
		ids, firstCY := b.addHostColumn(core, slugOf)
		_ = ids
		if haveTip {
			b.elements = append(b.elements, b.arrow(tipCX, tipCY, coreColX, firstCY, "", "")...)
		}
		tipCX, tipCY, haveTip = coreColX+exHostW, firstCY, true
	}

	bySubnet := map[string][]*model.Host{}
	var subnetOrder []string
	for _, h := range snap.Hosts {
		if coreID[h.ID] {
			continue
		}
		sn := h.Subnet
		if sn == "" {
			sn = "(unknown)"
		}
		if _, ok := bySubnet[sn]; !ok {
			subnetOrder = append(subnetOrder, sn)
		}
		bySubnet[sn] = append(bySubnet[sn], h)
	}
	sort.Strings(subnetOrder)

	subnetX, subnetY := b.x, 0.0
	for _, sn := range subnetOrder {
		hosts := bySubnet[sn]
		sort.Slice(hosts, func(i, j int) bool { return hosts[i].PrimaryIP() < hosts[j].PrimaryIP() })
		_, centerY := b.addSubnetPanel(subnetX, subnetY, sn, hosts, slugOf)
		if haveTip {
			b.elements = append(b.elements, b.arrow(tipCX, tipCY, subnetX, centerY, "", "")...)
		}
		subnetY += subnetGroupHeightEx(len(hosts)) + exRowGap
	}

	scene := exScene{
		Type: "excalidraw", Version: 2, Source: "https://github.com (topnet)",
		Elements: b.elements,
		AppState: map[string]interface{}{"gridSize": nil, "viewBackgroundColor": "#ffffff"},
		Files:    map[string]interface{}{},
	}
	data, err := json.MarshalIndent(scene, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// subnetSlug turns a subnet string (e.g. "172.16.8.0/24") into a stable,
// filesystem-safe folder name - just the network address, no mask
// (e.g. "172-16-8-0", not "172-16-8-0-24"). Deliberately simple and
// stateless (unlike slugger(), which tracks per-call uniqueness) so both
// the diagram and the subnet-notes writer compute the exact same slug for
// the same subnet independently, with nothing to keep in sync.
func subnetSlug(subnet string) string {
	base := subnet
	if i := strings.Index(base, "/"); i >= 0 {
		base = base[:i]
	}
	s := strings.Trim(slugRe.ReplaceAllString(base, "-"), "-")
	if s == "" {
		s = "unknown"
	}
	return strings.ToLower(s)
}

// subnetSlugFor is subnetSlug applied to a host's own subnet, with the same
// "(unknown)" fallback used everywhere a host has no recorded subnet.
func subnetSlugFor(h *model.Host) string {
	sn := h.Subnet
	if sn == "" {
		sn = "(unknown)"
	}
	return subnetSlug(sn)
}
