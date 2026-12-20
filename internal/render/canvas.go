// Package render draws the network diagram as a PNG using only the Go
// standard library plus golang.org/x/image (anti-aliased vector rasteriser and
// the embedded Go fonts). No Graphviz, no C libraries.
package render

import (
	"image"
	"image/color"
	"image/draw"
	"math"

	"golang.org/x/image/font"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"
	"golang.org/x/image/font/opentype"
	"golang.org/x/image/math/fixed"
	"golang.org/x/image/vector"
)

type pt struct{ X, Y float64 }

type rgb = color.NRGBA

func hex(v uint32) rgb {
	return rgb{R: uint8(v >> 16), G: uint8(v >> 8), B: uint8(v), A: 255}
}

// Canvas is an RGBA image with anti-aliased fill helpers.
type Canvas struct {
	Img   *image.RGBA
	alpha float64
}

func NewCanvas(w, h int, bg rgb) *Canvas {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(img, img.Bounds(), image.NewUniform(bg), image.Point{}, draw.Src)
	return &Canvas{Img: img, alpha: 1}
}

func (c *Canvas) W() int { return c.Img.Bounds().Dx() }
func (c *Canvas) H() int { return c.Img.Bounds().Dy() }

func lerp8(a, b uint8, t float64) uint8 { return uint8(float64(a) + (float64(b)-float64(a))*t) }

func bilerp(c00, c10, c01, c11 color.NRGBA, fx, fy float64) color.NRGBA {
	top := color.NRGBA{R: lerp8(c00.R, c10.R, fx), G: lerp8(c00.G, c10.G, fx), B: lerp8(c00.B, c10.B, fx), A: lerp8(c00.A, c10.A, fx)}
	bot := color.NRGBA{R: lerp8(c01.R, c11.R, fx), G: lerp8(c01.G, c11.G, fx), B: lerp8(c01.B, c11.B, fx), A: lerp8(c01.A, c11.A, fx)}
	return color.NRGBA{R: lerp8(top.R, bot.R, fy), G: lerp8(top.G, bot.G, fy), B: lerp8(top.B, bot.B, fy), A: lerp8(top.A, bot.A, fy)}
}

// Upscale returns img scaled up by an integer factor using bilinear
// interpolation (no new dependency: plain stdlib image/color math), so the
// exported PNG stays crisp when zoomed in an Obsidian/Excalidraw viewer
// instead of looking soft at its original, layout-driven pixel size.
func Upscale(img *image.RGBA, factor int) *image.RGBA {
	if factor <= 1 {
		return img
	}
	sw, sh := img.Bounds().Dx(), img.Bounds().Dy()
	dw, dh := sw*factor, sh*factor
	out := image.NewRGBA(image.Rect(0, 0, dw, dh))
	for y := 0; y < dh; y++ {
		sy := float64(y) / float64(factor)
		y0 := int(sy)
		y1 := y0 + 1
		if y1 >= sh {
			y1 = sh - 1
		}
		fy := sy - float64(y0)
		for x := 0; x < dw; x++ {
			sx := float64(x) / float64(factor)
			x0 := int(sx)
			x1 := x0 + 1
			if x1 >= sw {
				x1 = sw - 1
			}
			fx := sx - float64(x0)
			c00 := color.NRGBAModel.Convert(img.At(x0, y0)).(color.NRGBA)
			c10 := color.NRGBAModel.Convert(img.At(x1, y0)).(color.NRGBA)
			c01 := color.NRGBAModel.Convert(img.At(x0, y1)).(color.NRGBA)
			c11 := color.NRGBAModel.Convert(img.At(x1, y1)).(color.NRGBA)
			out.Set(x, y, bilerp(c00, c10, c01, c11, fx, fy))
		}
	}
	return out
}

func (c *Canvas) col(cl rgb) rgb {
	cl.A = uint8(float64(cl.A) * c.alpha)
	return cl
}

// fill rasterises the path built by build (in absolute canvas coordinates).
func (c *Canvas) fill(x0, y0, x1, y1 float64, cl rgb, build func(z *vector.Rasterizer, ox, oy float32)) {
	b := image.Rect(int(math.Floor(x0))-1, int(math.Floor(y0))-1, int(math.Ceil(x1))+1, int(math.Ceil(y1))+1).Intersect(c.Img.Bounds())
	if b.Empty() {
		return
	}
	z := vector.NewRasterizer(b.Dx(), b.Dy())
	build(z, float32(-b.Min.X), float32(-b.Min.Y))
	z.Draw(c.Img, b, image.NewUniform(c.col(cl)), image.Point{})
}

func bounds(pts []pt) (x0, y0, x1, y1 float64) {
	x0, y0, x1, y1 = pts[0].X, pts[0].Y, pts[0].X, pts[0].Y
	for _, p := range pts {
		x0, y0 = math.Min(x0, p.X), math.Min(y0, p.Y)
		x1, y1 = math.Max(x1, p.X), math.Max(y1, p.Y)
	}
	return
}

func (c *Canvas) Poly(pts []pt, cl rgb) {
	if len(pts) < 3 {
		return
	}
	x0, y0, x1, y1 := bounds(pts)
	c.fill(x0, y0, x1, y1, cl, func(z *vector.Rasterizer, ox, oy float32) {
		z.MoveTo(float32(pts[0].X)+ox, float32(pts[0].Y)+oy)
		for _, p := range pts[1:] {
			z.LineTo(float32(p.X)+ox, float32(p.Y)+oy)
		}
		z.ClosePath()
	})
}

func (c *Canvas) Rect(x, y, w, h float64, cl rgb) {
	c.Poly([]pt{{x, y}, {x + w, y}, {x + w, y + h}, {x, y + h}}, cl)
}

const kappa = 0.5522847498

func (c *Canvas) RRect(x, y, w, h, r float64, cl rgb) {
	r = math.Min(r, math.Min(w, h)/2)
	k := r * kappa
	c.fill(x, y, x+w, y+h, cl, func(z *vector.Rasterizer, ox, oy float32) {
		f := func(v float64) float32 { return float32(v) }
		X, Y := func(v float64) float32 { return f(v) + ox }, func(v float64) float32 { return f(v) + oy }
		z.MoveTo(X(x+r), Y(y))
		z.LineTo(X(x+w-r), Y(y))
		z.CubeTo(X(x+w-r+k), Y(y), X(x+w), Y(y+r-k), X(x+w), Y(y+r))
		z.LineTo(X(x+w), Y(y+h-r))
		z.CubeTo(X(x+w), Y(y+h-r+k), X(x+w-r+k), Y(y+h), X(x+w-r), Y(y+h))
		z.LineTo(X(x+r), Y(y+h))
		z.CubeTo(X(x+r-k), Y(y+h), X(x), Y(y+h-r+k), X(x), Y(y+h-r))
		z.LineTo(X(x), Y(y+r))
		z.CubeTo(X(x), Y(y+r-k), X(x+r-k), Y(y), X(x+r), Y(y))
		z.ClosePath()
	})
}

// RRectBorder draws a filled rounded rect with a border of width bw.
func (c *Canvas) RRectBorder(x, y, w, h, r, bw float64, fillC, border rgb) {
	c.RRect(x, y, w, h, r, border)
	c.RRect(x+bw, y+bw, w-2*bw, h-2*bw, math.Max(r-bw, 0), fillC)
}

// RRectCard draws a card with no border stroke at all: a soft, layered drop
// shadow (a few translucent rects, progressively tighter and darker, which
// fakes a blurred shadow without an actual blur filter) gives it visual
// separation from the page instead, then the flat fill on top - the "no
// bordes" look asked for, without the card silently blending into the page
// background the way a bare borderless fill would.
func (c *Canvas) RRectCard(x, y, w, h, r float64, fillC rgb) {
	for i, a := range []uint8{10, 16, 22} {
		off := float64(3 - i)
		c.RRect(x-off/2, y+off, w+off, h+off, r+off/2, rgb{R: 15, G: 23, B: 42, A: a})
	}
	c.RRect(x, y, w, h, r, fillC)
}

func (c *Canvas) Circle(cx, cy, r float64, cl rgb) {
	k := r * kappa
	c.fill(cx-r, cy-r, cx+r, cy+r, cl, func(z *vector.Rasterizer, ox, oy float32) {
		X, Y := func(v float64) float32 { return float32(v) + ox }, func(v float64) float32 { return float32(v) + oy }
		z.MoveTo(X(cx+r), Y(cy))
		z.CubeTo(X(cx+r), Y(cy+k), X(cx+k), Y(cy+r), X(cx), Y(cy+r))
		z.CubeTo(X(cx-k), Y(cy+r), X(cx-r), Y(cy+k), X(cx-r), Y(cy))
		z.CubeTo(X(cx-r), Y(cy-k), X(cx-k), Y(cy-r), X(cx), Y(cy-r))
		z.CubeTo(X(cx+k), Y(cy-r), X(cx+r), Y(cy-k), X(cx+r), Y(cy))
		z.ClosePath()
	})
}

// Line draws a straight segment of width w (butt caps).
func (c *Canvas) Line(x1, y1, x2, y2, w float64, cl rgb) {
	dx, dy := x2-x1, y2-y1
	l := math.Hypot(dx, dy)
	if l == 0 {
		return
	}
	nx, ny := -dy/l*w/2, dx/l*w/2
	c.Poly([]pt{{x1 + nx, y1 + ny}, {x2 + nx, y2 + ny}, {x2 - nx, y2 - ny}, {x1 - nx, y1 - ny}}, cl)
}

// Polyline draws connected segments with round joints.
func (c *Canvas) Polyline(pts []pt, w float64, cl rgb) {
	for i := 0; i+1 < len(pts); i++ {
		c.Line(pts[i].X, pts[i].Y, pts[i+1].X, pts[i+1].Y, w, cl)
		if i > 0 {
			c.Circle(pts[i].X, pts[i].Y, w/2, cl)
		}
	}
}

// Dashed draws a dashed straight segment.
func (c *Canvas) Dashed(x1, y1, x2, y2, w, dash, gap float64, cl rgb) {
	dx, dy := x2-x1, y2-y1
	l := math.Hypot(dx, dy)
	if l == 0 {
		return
	}
	ux, uy := dx/l, dy/l
	for d := 0.0; d < l; d += dash + gap {
		e := math.Min(d+dash, l)
		c.Line(x1+ux*d, y1+uy*d, x1+ux*e, y1+uy*e, w, cl)
	}
}

// Ring draws an arc band between radii r0 and r1, angles in radians (y down).
func (c *Canvas) Ring(cx, cy, r0, r1, a0, a1 float64, cl rgb) {
	const n = 24
	var pts []pt
	for i := 0; i <= n; i++ {
		a := a0 + (a1-a0)*float64(i)/n
		pts = append(pts, pt{cx + r1*math.Cos(a), cy + r1*math.Sin(a)})
	}
	for i := n; i >= 0; i-- {
		a := a0 + (a1-a0)*float64(i)/n
		pts = append(pts, pt{cx + r0*math.Cos(a), cy + r0*math.Sin(a)})
	}
	c.Poly(pts, cl)
}

// ---- text -------------------------------------------------------------------

type Fonts struct {
	Reg, Small, Tiny, Bold, Head, Title, Big font.Face
}

func loadFonts() *Fonts {
	reg, _ := opentype.Parse(goregular.TTF)
	bold, _ := opentype.Parse(gobold.TTF)
	mk := func(f *opentype.Font, size float64) font.Face {
		fc, _ := opentype.NewFace(f, &opentype.FaceOptions{Size: size, DPI: 72, Hinting: font.HintingFull})
		return fc
	}
	return &Fonts{Reg: mk(reg, 12), Small: mk(reg, 10.5), Tiny: mk(reg, 9.5), Bold: mk(bold, 12),
		Head: mk(bold, 15), Title: mk(bold, 28), Big: mk(bold, 34)}
}

func textW(f font.Face, s string) int { return font.MeasureString(f, s).Ceil() }

// fit truncates s with an ellipsis so it is at most maxW pixels wide.
func fit(f font.Face, s string, maxW int) string {
	if textW(f, s) <= maxW {
		return s
	}
	r := []rune(s)
	for len(r) > 1 {
		r = r[:len(r)-1]
		if t := string(r) + "…"; textW(f, t) <= maxW {
			return t
		}
	}
	return "…"
}

// wrapName splits a long device name onto two lines instead of cutting it
// with an ellipsis - hostnames like "ACADEMY-AEN-MANAGEMENT01" are still
// fully readable this way, where fit() would hide the part that actually
// tells two similar hosts apart. It looks for a "-", "_", "." or " " near
// the middle of the string to break on (hostnames are almost always built
// from hyphen/underscore/dot-separated words, and a plain label like
// "Attacker machine" is space-separated, so this reliably lands on a word
// boundary rather than mid-word); if no such split keeps both halves
// within maxW, it falls back to a single ellipsized line via fit().
func wrapName(f font.Face, s string, maxW int) []string {
	if textW(f, s) <= maxW {
		return []string{s}
	}
	best := -1
	mid := len(s) / 2
	for i, r := range s {
		if r == '-' || r == '_' || r == '.' || r == ' ' {
			if best == -1 || abs(i-mid) < abs(best-mid) {
				best = i
			}
		}
	}
	if best > 0 && best < len(s)-1 {
		line1, line2 := s[:best+1], s[best+1:]
		if s[best] == ' ' {
			line1 = s[:best] // drop the space itself from either line
		}
		if textW(f, line1) <= maxW && textW(f, line2) <= maxW {
			return []string{line1, line2}
		}
	}
	return []string{fit(f, s, maxW)}
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// Text draws s with its baseline at y. align: 0 left, 1 centre, 2 right.
func (c *Canvas) Text(f font.Face, x, y float64, s string, cl rgb, align int) {
	w := float64(textW(f, s))
	switch align {
	case 1:
		x -= w / 2
	case 2:
		x -= w
	}
	d := &font.Drawer{Dst: c.Img, Src: image.NewUniform(c.col(cl)), Face: f, Dot: fixed.P(int(x+0.5), int(y+0.5))}
	d.DrawString(s)
}
