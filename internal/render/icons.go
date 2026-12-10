package render

import "math"

// Icons are drawn on a 64x64 design grid, scaled to `size` pixels.
type ig struct {
	c      *Canvas
	x0, y0 float64
	k      float64
}

func (g ig) X(v float64) float64 { return g.x0 + v*g.k }
func (g ig) Y(v float64) float64 { return g.y0 + v*g.k }
func (g ig) rect(x, y, w, h float64, c rgb) {
	g.c.Rect(g.X(x), g.Y(y), w*g.k, h*g.k, c)
}
func (g ig) rr(x, y, w, h, r float64, c rgb) {
	g.c.RRect(g.X(x), g.Y(y), w*g.k, h*g.k, r*g.k, c)
}
func (g ig) circ(x, y, r float64, c rgb) { g.c.Circle(g.X(x), g.Y(y), r*g.k, c) }
func (g ig) line(x1, y1, x2, y2, w float64, c rgb) {
	g.c.Line(g.X(x1), g.Y(y1), g.X(x2), g.Y(y2), w*g.k, c)
}
func (g ig) poly(c rgb, p ...float64) {
	pts := make([]pt, 0, len(p)/2)
	for i := 0; i+1 < len(p); i += 2 {
		pts = append(pts, pt{g.X(p[i]), g.Y(p[i+1])})
	}
	g.c.Poly(pts, c)
}

var (
	cWhite  = hex(0xffffff)
	cGrey   = hex(0x94a3b8)
	cSlate  = hex(0x334155)
	cSlate2 = hex(0x475569)
	cDark   = hex(0x1f2937)
	cGreen  = hex(0x22c55e)
	cBlue   = hex(0x2563eb)
)

func monitor(g ig, screen rgb) {
	g.rect(28, 46, 8, 8, cGrey)
	g.rr(19, 53, 26, 5, 2, cGrey)
	g.rr(5, 6, 54, 42, 4, cDark)
	g.rect(8.5, 9.5, 47, 35, screen)
}

// laptop draws a dark clamshell laptop (bezel + screen + keyboard deck),
// used for the "You" hacker icon and the Windows/Linux workstation icons -
// a distinct silhouette from the office-monitor "pc" icon and from the
// server rack icon, so a workstation doesn't read as either of those.
func laptop(g ig, screen rgb) {
	// Screen bezel's bottom edge (4+46=50) lands exactly on the keyboard
	// deck's top edge (y=50) - no gap between them, so it reads as one
	// solid clamshell instead of two floating pieces.
	g.rr(9, 4, 46, 46, 3, cDark)    // screen bezel
	g.rect(12.5, 7, 39, 36, screen) // screen itself
	// A faint glassy highlight along the screen's top-left, low-alpha so it
	// reads as a reflection rather than a visible shape of its own - a small
	// touch that keeps the laptop family (win/unix) from looking flat.
	g.poly(rgb{R: 255, G: 255, B: 255, A: 22}, 14, 8, 24, 8, 16, 41, 13, 41)
	g.poly(cSlate2, 8, 50, 4, 58, 60, 58, 56, 50) // keyboard deck, angled
	g.rr(26, 53, 12, 2, 1, cSlate)                // trackpad notch
}

// tuxGlyph draws the real Tux artwork (internal/render/assets/tux.png) in a
// 32x32 design box - replaced an earlier hand-drawn silhouette that kept
// reading as a crude approximation next to the actual mascot. Used as-is
// both for the small Linux OS badge (on a white halo) and the Linux
// workstation laptop screen (near-black) - the source PNG's own white
// highlights and black body already read fine on either background.
func tuxGlyph(g ig) { g.image(tuxImg, 2, 1, 28, 30) }

// orcaGlyph draws the user's own hacking-distro logo (assets/orca.png) in a
// 32x32 design box, for the "You" node's laptop screen.
func orcaGlyph(g ig) { g.image(orcaImg, 1, 1, 30, 30) }

// winGlyph draws the four-pane Windows flag in a 32x32 design box - shared
// by the small Windows OS badge and the Windows workstation laptop screen.
// Panes are rounded with a visible gap between them (not touching squares),
// so it reads as the actual flag rather than a blocky plus-sign.
func winGlyph(g ig) {
	pane := func(x, y float64, c2 rgb) { g.rr(x, y, 12, 12, 1.5, c2) }
	pane(3, 3, hex(0xf25022))
	pane(17, 3, hex(0x7fba00))
	pane(3, 17, hex(0x00a4ef))
	pane(17, 17, hex(0xffb900))
}

// screenBadge draws glyph (designed on a 32x32 grid) centred inside the
// laptop's screen, scaled down to `size` design units.
func screenBadge(g ig, size float64, glyph func(ig)) {
	sub := ig{c: g.c, x0: g.X(32 - size/2), y0: g.Y(23.5 - size/2), k: g.k * (size / 32)}
	glyph(sub)
}

// serverBody draws the violet server-rack chassis - exactly the look the
// server icon already had, extracted so "dc" can reuse it unchanged and
// just add its own badge on top, rather than touching this design at all.
func serverBody(g ig) {
	g.rr(14, 5, 36, 54, 4, hex(0x2e1065)) // deep violet chassis
	for i := 0; i < 3; i++ {
		y := 9 + float64(i)*16.5
		g.rr(18, y, 28, 13, 2, hex(0x5b21b6)) // violet rack unit
		g.circ(23, y+6.5, 2, cGreen)
		g.circ(29, y+6.5, 2, hex(0xf59e0b))
		g.line(34, y+6.5, 42, y+6.5, 2, hex(0xc4b5fd))
	}
}

// DrawIcon draws the icon `kind` centred on (cx, cy) with the given pixel size.
func DrawIcon(c *Canvas, f *Fonts, kind string, cx, cy, size float64) {
	g := ig{c: c, x0: cx - size/2, y0: cy - size/2, k: size / 64}
	switch kind {
	case "hacker":
		// The "You" node: same laptop family as win/unix, badged with the
		// user's own hacking-distro logo on the screen - same pattern as
		// the Windows flag / Tux badges, just a different OS logo.
		laptop(g, hex(0x0b0e14))
		screenBadge(g, 26, orcaGlyph)
	case "win":
		// Same dark laptop family as the "You" icon (not the old plain
		// monitor-with-panes), badged with the real Windows flag on the
		// screen so it still reads as Windows at a glance.
		laptop(g, hex(0x0b1220))
		screenBadge(g, 23, winGlyph)
	case "unix":
		// Same laptop family, badged with the real Tux artwork on the
		// screen - instantly reads as "Linux" alongside the Windows laptop.
		laptop(g, hex(0x05140c))
		screenBadge(g, 26, tuxGlyph)
	case "mac":
		monitor(g, hex(0xe2e8f0))
		g.circ(32, 28, 9, hex(0x475569))
		g.circ(36.5, 23, 3.2, hex(0xe2e8f0))
		g.poly(hex(0x475569), 32, 19, 35, 14, 38, 15, 35, 19)
	case "pc":
		// A generic workstation whose OS wasn't identified - previously just
		// a bare ring (read as an abstract "power button" rather than a
		// computer in use). Now a simple desktop: an open window with a
		// title bar over a taskbar strip, reading clearly as "a PC screen"
		// without implying any specific OS.
		monitor(g, hex(0xcbd5e1))
		g.rr(13, 13, 38, 24, 2, cWhite)
		g.rr(13, 13, 38, 7, 2, hex(0x94a3b8))
		for i, cxo := range []float64{17.5, 21.5, 25.5} {
			g.circ(cxo, 16.5, 1.1, []rgb{hex(0xef4444), hex(0xf59e0b), cGreen}[i])
		}
		g.line(18, 26, 44, 26, 1.4, hex(0xcbd5e1))
		g.line(18, 30, 38, 30, 1.4, hex(0xcbd5e1))
		g.rect(8.5, 39, 47, 5.5, hex(0x334155)) // taskbar
	case "server":
		serverBody(g) // untouched - this is the design the user explicitly likes
	case "dc":
		// Domain controller: the exact same server chassis (never touching
		// that design), plus a small gold diamond on top instead of a plain
		// circle - a shape that reads as "a badge/marker", not just a dot.
		// The actual "DC" text lives in the corner badge drawn in the main
		// diagram (drawHost); this is the compact version for small sizes
		// (the legend) where text wouldn't be legible anyway.
		serverBody(g)
		g.poly(hex(0xca8a04), 32, 0.5, 38.5, 7, 32, 13.5, 25.5, 7)
		g.poly(hex(0xfacc15), 32, 2.3, 36.7, 7, 32, 11.7, 27.3, 7)
	case "router":
		g.circ(32, 32, 26, hex(0x1d4ed8))
		g.circ(32, 32, 23, cBlue)
		for _, d := range [][2]float64{{0, -1}, {0, 1}, {-1, 0}, {1, 0}} {
			dx, dy := d[0], d[1]
			g.line(32+dx*4, 32+dy*4, 32+dx*15, 32+dy*15, 3.4, cWhite)
			tx, ty := 32+dx*21, 32+dy*21
			bx, by := 32+dx*13, 32+dy*13
			g.poly(cWhite, tx, ty, bx-dy*6, by+dx*6, bx+dy*6, by-dx*6)
		}
	case "switch", "network":
		g.rr(3, 18, 58, 30, 4, hex(0x0369a1))
		g.rect(3, 18, 58, 5, hex(0x0284c7))
		for i := 0; i < 8; i++ {
			x := 7.5 + float64(i)*6.7
			g.rr(x, 31, 5, 8, 1, hex(0xe0f2fe))
			g.circ(x+2.5, 26.5, 1.3, cGreen)
		}
		g.line(10, 43.5, 22, 43.5, 1.8, hex(0xbae6fd))
		g.line(42, 43.5, 54, 43.5, 1.8, hex(0xbae6fd))
	case "firewall":
		mort := hex(0xfed7aa)
		g.rr(4, 10, 56, 44, 3, hex(0xea580c))
		for _, y := range []float64{24.7, 39.3} {
			g.line(4, y, 60, y, 1.8, mort)
		}
		for r, xs := range [][]float64{{20, 40}, {10, 30, 50}, {20, 40}, {10, 30, 50}} {
			y0 := 10 + float64(r)*14.6
			for _, x := range xs {
				g.line(x, y0, x, y0+14.6, 1.8, mort)
			}
		}
	case "ap":
		g.rr(8, 42, 48, 13, 5, cSlate2)
		g.circ(18, 48.5, 2, cGreen)
		g.circ(32, 36, 3.6, cBlue)
		for _, r := range []float64{10, 18, 26} {
			g.c.Ring(g.X(32), g.Y(36), (r-2.6)*g.k, (r+0.4)*g.k, -2.45, -0.69, cBlue)
		}
	case "printer":
		g.rr(17, 5, 30, 18, 2, cWhite)
		g.rr(17, 5, 30, 18, 2, hex(0xe2e8f0))
		g.rect(19.5, 7.5, 25, 15, cWhite)
		g.rr(5, 20, 54, 26, 5, cSlate2)
		g.rr(15, 38, 34, 20, 2, hex(0xe2e8f0))
		g.rect(17, 40, 30, 16, cWhite)
		g.line(21, 46, 43, 46, 1.6, cGrey)
		g.line(21, 51, 37, 51, 1.6, cGrey)
		g.circ(51, 27, 2.2, cGreen)
	case "camera":
		g.rr(6, 16, 42, 30, 5, cDark)
		g.circ(27, 31, 11, hex(0x0f172a))
		g.circ(27, 31, 7, hex(0x1e3a5f))
		g.circ(27, 31, 3.5, hex(0x38bdf8))
		g.poly(hex(0x374151), 48, 25, 59, 17, 59, 45, 48, 37)
		g.circ(12, 22, 2, hex(0xef4444))
	case "phone":
		g.rr(17, 3, 30, 58, 6, cDark)
		g.rr(20.5, 9, 23, 41, 2, hex(0x60a5fa))
		g.circ(32, 55.5, 2, cGrey)
	case "vm":
		g.poly(hex(0xc4b5fd), 32, 5, 57, 18, 32, 31, 7, 18)
		g.poly(hex(0x8b5cf6), 7, 18, 32, 31, 32, 59, 7, 46)
		g.poly(hex(0x6d28d9), 57, 18, 32, 31, 32, 59, 57, 46)
	case "iot":
		for i := 0; i < 4; i++ {
			o := 21 + float64(i)*7
			g.rect(o-1.5, 8, 3, 9, cGrey)
			g.rect(o-1.5, 47, 3, 9, cGrey)
			g.rect(8, o-1.5, 9, 3, cGrey)
			g.rect(47, o-1.5, 9, 3, cGrey)
		}
		g.rr(14, 14, 36, 36, 4, hex(0x0f766e))
		g.rr(22, 22, 20, 20, 2, hex(0x14b8a6))
		g.circ(32, 32, 3, cWhite)
	case "internet":
		o := hex(0x60a5fa)
		i := hex(0xdbeafe)
		for _, s := range []struct{ x, y, r float64 }{{20, 38, 14}, {34, 28, 17}, {48, 38, 13}} {
			g.circ(s.x, s.y, s.r+1.8, o)
		}
		g.rect(20, 38, 28, 15, o)
		for _, s := range []struct{ x, y, r float64 }{{20, 38, 14}, {34, 28, 17}, {48, 38, 13}} {
			g.circ(s.x, s.y, s.r, i)
		}
		g.rect(20, 36, 28, 15.2, i)
		g.c.Text(f.Bold, g.X(34), g.Y(43), "WWW", hex(0x2563eb), 1)
	case "subnet":
		// The "Target" node in the pivot-chain breadcrumb: a whole IP range,
		// not one device - drawn as a small self-contained hub-and-spoke
		// mesh inside a rounded card. Deliberately not the switch icon: that
		// one has cable stubs meant to connect to a real panel, which here
		// would just dangle toward nothing.
		g.rr(4, 4, 56, 56, 10, hex(0xe0e7ff))
		hub := [2]float64{32, 33}
		pts := [][2]float64{{18, 20}, {46, 19}, {17, 47}, {47, 46}}
		for _, p := range pts {
			g.line(hub[0], hub[1], p[0], p[1], 2, hex(0xa5b4fc))
		}
		g.circ(hub[0], hub[1], 5, hex(0x4338ca))
		for _, p := range pts {
			g.circ(p[0], p[1], 4, hex(0x4f46e5))
		}
	default: // unknown
		g.rr(8, 8, 48, 48, 9, hex(0xcbd5e1))
		g.c.Text(f.Big, g.X(32), g.Y(44), "?", hex(0x64748b), 1)
	}
}

// DrawOSBadge draws a small corner badge showing the OS on top of an icon
// that doesn't already encode it visually (server/vm/iot/router/firewall/
// switch all use one generic icon per type regardless of OS - without this,
// a Windows DC and a Linux box both just look like "purple rack", which is
// exactly the "todos los iconos son iguales" complaint). Call it after
// DrawIcon, centred on the same (cx, cy); size should match the icon's size.
func DrawOSBadge(c *Canvas, f *Fonts, os string, cx, cy, size float64) {
	var glyph func(g ig)
	switch os {
	case "windows":
		glyph = winGlyph
	case "linux", "unix", "embedded":
		glyph = tuxGlyph
	case "macos", "ios":
		glyph = func(g ig) {
			g.circ(16, 17, 10, hex(0x475569))
			g.circ(21, 11, 3, hex(0xe2e8f0))
		}
	default:
		return // unknown OS: no badge rather than a misleading one
	}
	bs := size * 0.46
	bx, by := cx+size/2-bs*0.62, cy+size/2-bs*0.62
	c.Circle(bx, by, bs/2+3, cWhite) // white halo so the badge separates from the icon behind it
	g := ig{c: c, x0: bx - bs/2, y0: by - bs/2, k: bs / 32}
	glyph(g)
}

// IconKind picks the icon for a device type / OS.
func IconKind(typ, os string) string {
	switch typ {
	case "pc":
		switch os {
		case "windows":
			return "win"
		case "macos", "ios":
			return "mac"
		case "linux", "unix", "embedded":
			return "unix"
		}
		return "pc"
	case "server", "dc", "router", "firewall", "switch", "ap", "printer", "camera", "phone", "vm", "iot", "network":
		return typ
	}
	return "unknown"
}

var _ = math.Pi
