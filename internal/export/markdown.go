package export

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"topnet/internal/model"
)

// Markdown writes a CAPE/report-friendly set of Markdown files into dir: one
// <subnet-slug>/<slug>.md per host (grouped by subnet, alongside that
// subnet's own Summary.md - see WriteSubnetNotes) with its ports, names,
// sources and directly-connected neighbours - all cross-linked both ways, so
// clicking through during a writeup/exam needs nothing but a Markdown viewer
// (and, to open/edit the diagram, Excalidraw itself).
// pivotHostID, when non-empty, is the ID of the host this scan is pivoting
// through (see export.PivotSummary.MatchedHostID) - its page gets "## State
// / User-level access" pre-ticked the first time it's written, since
// tunnelling through it already implies at least that much access.
func Markdown(snap *model.Snapshot, dir, pivotHostID string) error {
	byID := map[string]*model.Host{}
	for _, h := range snap.Hosts {
		byID[h.ID] = h
	}
	slug := slugger()
	slugOf := map[string]string{}
	for _, h := range snap.Hosts {
		slugOf[h.ID] = slug(hostSlugSeed(h))
	}

	neighbors := map[string][]model.Link{}
	for _, l := range snap.Links {
		neighbors[l.A] = append(neighbors[l.A], l)
		neighbors[l.B] = append(neighbors[l.B], model.Link{A: l.B, B: l.A, Kind: l.Kind, Label: l.Label})
	}
	flowsBy := map[string][]model.Flow{}
	for _, fl := range snap.Flows {
		flowsBy[fl.Src] = append(flowsBy[fl.Src], fl)
		flowsBy[fl.Dst] = append(flowsBy[fl.Dst], fl)
	}

	hosts := make([]*model.Host, len(snap.Hosts))
	copy(hosts, snap.Hosts)
	sort.Slice(hosts, func(i, j int) bool {
		ci, cj := hosts[i].Confirmed, hosts[j].Confirmed
		if ci != cj {
			return ci // confirmed hosts first
		}
		return hosts[i].PrimaryIP() < hosts[j].PrimaryIP()
	})

	for _, h := range hosts {
		subDir := filepath.Join(dir, subnetSlugFor(h))
		if err := os.MkdirAll(subDir, 0o755); err != nil {
			return err
		}
		if err := writeHostMD(subDir, h, snap, byID, neighbors[h.ID], flowsBy[h.ID], slugOf, h.ID == pivotHostID && pivotHostID != ""); err != nil {
			return err
		}
	}
	return nil
}

// summaryImgRe matches the single data-URI image line WriteSummary writes at
// the top of Summary.md, so a later run can refresh just that line (the PNG
// changes every scan) without touching anything the user typed below it.
var summaryImgRe = regexp.MustCompile(`(?m)^!\[network map\]\(data:image/png;base64,[A-Za-z0-9+/=]*\)$`)

// WriteSummary creates Summary.md for the whole engagement, at the top level
// of the output directory (not one per subnet) - a plain notes/credentials
// scratchpad, meant to be filled in by hand as the engagement goes on. Unlike
// the host pages (regenerated fresh from scan data every run), everything
// below the image in Summary.md is only ever written once: if the file
// already exists, this leaves the rest of it untouched, so re-scanning
// (another pivot hop, -resume, a newly found subnet) never clobbers notes or
// credentials written down by hand. The embedded picture is the one
// exception - it's replaced in place with the freshly-rendered PNG every
// run (via summaryImgRe, matched against the exact line this function itself
// writes) so the diagram shown here doesn't go stale, while the Notes/
// Credentials sections below it are never touched. If that line can't be
// found in an existing file (edited by hand into something else, or from an
// older version of the tool), nothing is changed - overwriting blind, in the
// wrong spot, is worse than leaving a stale picture. Embedded as a base64
// data URI, not a "![[filename]]" wiki-link - a wiki-link breaks the moment
// anything (an Obsidian image-renaming plugin, a manual rename) touches the
// PNG's filename on disk.
func WriteSummary(snap *model.Snapshot, dir string, pngName string) error {
	path := filepath.Join(dir, "Summary.md")
	embed := ""
	if pngName != "" {
		if b, err := os.ReadFile(filepath.Join(dir, pngName)); err == nil {
			embed = fmt.Sprintf("![network map](data:image/png;base64,%s)", base64.StdEncoding.EncodeToString(b))
		}
	}
	if existing, err := os.ReadFile(path); err == nil {
		if embed == "" || !summaryImgRe.Match(existing) {
			return nil
		}
		updated := summaryImgRe.ReplaceAllLiteralString(string(existing), embed)
		if updated == string(existing) {
			return nil
		}
		return os.WriteFile(path, []byte(updated), 0o644)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	title := snap.Meta.Title
	if title == "" {
		title = "Summary"
	}
	if embed != "" {
		embed += "\n\n"
	}
	content := fmt.Sprintf(
		"# %s\n\n%s*author: z1rov*\n\n## Notes\n\n1. e.g. first compromise [[172-16-8-120]] (Obsidian finds a host by its\n"+
			"   filename, wherever its subnet folder is)\n2. \n3. \n\n## Credentials\n\n"+
			"| User | Pass / hash | Host | Notes |\n|---|---|---|---|\n|  |  |  |  |\n|  |  |  |  |\n",
		title, embed)
	return os.WriteFile(path, []byte(content), 0o644)
}

// hostStateItems are the labels of the manual compromise-tracking checklist
// on every host page. Order here is the order they're written in.
var hostStateItems = []string{"Not compromised", "User-level access", "Root / SYSTEM"}

var hostStateLineRe = regexp.MustCompile(`(?m)^- \[([ xX])\] (.+)$`)

// preserveHostState reads whichever of hostStateItems are already ticked in
// the host page at path (if it exists yet) and returns the checklist lines
// to write, carrying those ticks forward. Host pages are otherwise
// regenerated from scan data on every run, which would silently reset any
// box you'd checked by hand during the engagement - this is the one part of
// the page read back from disk first instead of rebuilt from scratch.
// defaultUserLevel pre-ticks "User-level access" the first time the page is
// written (no existing file to read marks from yet) - meant for the host
// this scan is pivoting through, where that much access is already implied.
func preserveHostState(path string, defaultUserLevel bool) []string {
	marks := map[string]string{}
	existing := false
	if b, err := os.ReadFile(path); err == nil {
		existing = true
		for _, m := range hostStateLineRe.FindAllStringSubmatch(string(b), -1) {
			marks[strings.TrimSpace(m[2])] = m[1]
		}
	}
	lines := make([]string, len(hostStateItems))
	for i, label := range hostStateItems {
		mark := marks[label]
		if mark == "" {
			mark = " "
			if !existing && defaultUserLevel && label == "User-level access" {
				mark = "x"
			}
		}
		lines[i] = fmt.Sprintf("- [%s] %s", mark, label)
	}
	return lines
}

const nmapPlaceholder = "(paste your nmap output here)"

var nmapBlockRe = regexp.MustCompile("(?s)### nmap output\n\n```\n(.*?)\n```")

// preserveNmapOutput reads back whatever is already inside the "### nmap
// output" code fence on the host page at path (if it exists), the same way
// preserveHostState reads back ticked boxes - so pasting in a real nmap run
// isn't wiped the next time this page is regenerated from scan data.
func preserveNmapOutput(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return nmapPlaceholder
	}
	m := nmapBlockRe.FindSubmatch(b)
	if m == nil {
		return nmapPlaceholder
	}
	return string(m[1])
}

func writeHostMD(subDir string, h *model.Host, snap *model.Snapshot, byID map[string]*model.Host, links []model.Link, flows []model.Flow, slugOf map[string]string, isPivot bool) error {
	var b strings.Builder
	name := h.DisplayName()
	if name == "" {
		name = h.PrimaryIP()
	}
	if name == "" {
		name = h.ID
	}
	fmt.Fprintf(&b, "# %s\n\n", name)
	// Links back up a level: the diagram first (easier to navigate from
	// than the plain overview page), plus the engagement's one Summary.md.
	fmt.Fprintf(&b, "[← back to diagram](../network-map.excalidraw) · [go to Summary](../Summary.md)\n\n")

	// Key facts as a bold-label list, not a bordered table - a stronger
	// "---" rule (below) separates this block from what follows instead of
	// a table grid. Kept deliberately short (IP/Type/OS/Subnet) - anything
	// more (OS detail, confirmed-alive, which phase found it) is scan
	// bookkeeping that belongs in the raw inventory.json, not on the page
	// you actually read during an engagement.
	if ip := h.PrimaryIP(); ip != "" {
		fmt.Fprintf(&b, "**IP:** %s  \n", ip)
	}
	if len(h.IPs) > 1 {
		fmt.Fprintf(&b, "**Other IPs:** %s  \n", strings.Join(h.IPs[1:], ", "))
	}
	if h.MAC != "" {
		fmt.Fprintf(&b, "**MAC:** %s  \n", h.MAC)
	}
	if h.Vendor != "" {
		fmt.Fprintf(&b, "**Vendor:** %s  \n", h.Vendor)
	}
	if h.Type != "" {
		fmt.Fprintf(&b, "**Type:** %s  \n", h.Type)
	}
	if h.OS != "" {
		fmt.Fprintf(&b, "**OS:** %s  \n", h.OS)
	}
	if len(h.Names) > 1 {
		fmt.Fprintf(&b, "**Other names:** %s  \n", strings.Join(h.Names[1:], ", "))
	}
	if h.Subnet != "" {
		fmt.Fprintf(&b, "**Subnet:** %s  \n", h.Subnet)
	}
	if h.Gateway {
		fmt.Fprintf(&b, "**Role:** gateway  \n")
	}
	b.WriteString("\n---\n\n")

	hostPath := filepath.Join(subDir, slugOf[h.ID]+".md")

	// A manual compromise-tracking checklist, for filling in by hand during
	// the engagement rather than anything topnet infers from a scan. Unlike
	// the rest of this page (regenerated fresh from scan data every run),
	// these three lines are read back from the existing file first, so
	// ticking a box survives a later -resume or re-scan instead of being
	// silently reset.
	b.WriteString("## State\n\n")
	for _, line := range preserveHostState(hostPath, isPivot) {
		b.WriteString(line + "\n")
	}
	b.WriteString("\n---\n\n")

	// Just the box for your own nmap output - real service detail comes
	// from that, not from topnet's own quick port probe. Read back from the
	// existing file first (like ## State above), so it survives a later
	// re-scan. The ports topnet itself found are still noted under ##
	// Found below, as a reference, not duplicated here as a table.
	fmt.Fprintf(&b, "## Open ports\n\n```\n%s\n```\n\n", preserveNmapOutput(hostPath))
	b.WriteString("---\n\n")

	// Everything topnet found on its own (not for acting on directly, just
	// reference) goes last, under one heading, below the manual sections
	// above.
	var found strings.Builder
	if h.SysDescr != "" {
		fmt.Fprintf(&found, "### SNMP sysDescr\n\n```\n%s\n```\n\n", h.SysDescr)
	}
	if len(links) > 0 {
		found.WriteString("### Connected to\n\n")
		seen := map[string]bool{}
		for _, l := range links {
			if seen[l.B] || l.B == h.ID {
				continue
			}
			seen[l.B] = true
			other := byID[l.B]
			if other == nil {
				continue
			}
			oname := other.DisplayName()
			if oname == "" {
				oname = other.PrimaryIP()
			}
			if oname == "" {
				oname = other.ID
			}
			kind := l.Kind
			if kind == "" {
				kind = "link"
			}
			if s, ok := slugOf[other.ID]; ok {
				rel := s + ".md"
				if osn := subnetSlugFor(other); osn != subnetSlugFor(h) {
					rel = "../" + osn + "/" + s + ".md"
				}
				fmt.Fprintf(&found, "- [%s](%s) (%s)\n", mdEscape(oname), rel, kind)
			}
		}
		found.WriteString("\n")
	}
	if len(flows) > 0 {
		found.WriteString("### Observed traffic\n\n")
		sort.Slice(flows, func(i, j int) bool { return flows[i].Bytes > flows[j].Bytes })
		max := len(flows)
		if max > 20 {
			max = 20
		}
		for _, fl := range flows[:max] {
			peer := fl.Dst
			if peer == h.ID {
				peer = fl.Src
			}
			fmt.Fprintf(&found, "- %s - %s/%d - %d packets, %d bytes\n", peer, fl.Proto, fl.Port, fl.Packets, fl.Bytes)
		}
		found.WriteString("\n")
	}
	if found.Len() > 0 {
		b.WriteString("## Found\n\n")
		b.WriteString(found.String())
	}

	b.WriteString("---\n*generated by topnet · author: z1rov*\n")
	return os.WriteFile(hostPath, []byte(b.String()), 0o644)
}

func hostSlugSeed(h *model.Host) string {
	if ip := h.PrimaryIP(); ip != "" {
		return ip
	}
	if n := h.DisplayName(); n != "" {
		return n
	}
	if h.MAC != "" {
		return h.MAC
	}
	return h.ID
}

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9]+`)

// slugger returns a function turning a seed string into a unique,
// filesystem-safe slug - so "192.168.1.5" and "SCCM01" each get their own
// stable, never-reused .md filename even if two hosts would otherwise
// collide (e.g. same hostname seen on two IPs).
func slugger() func(string) string {
	used := map[string]int{}
	return func(seed string) string {
		base := strings.Trim(slugRe.ReplaceAllString(seed, "-"), "-")
		if base == "" {
			base = "host"
		}
		base = strings.ToLower(base)
		n := used[base]
		used[base] = n + 1
		if n == 0 {
			return base
		}
		return fmt.Sprintf("%s-%d", base, n)
	}
}

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	return strings.ReplaceAll(s, "\n", " ")
}
