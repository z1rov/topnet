package render

import (
	"bytes"
	"embed"
	"image"
	"image/color"
	"image/draw"
	_ "image/png"
	"math"
)

//go:embed assets/tux.png assets/orca.png
var assetFS embed.FS

// tuxImg is the real Tux artwork (the Linux mascot, freely released for any
// use by its creator, Larry Ewing), decoded once and reused for every draw -
// used in place of a hand-drawn silhouette for the Linux OS badge and the
// Linux workstation icon, since a procedural redraw kept looking like a
// crude approximation next to the reference image.
var tuxImg = mustLoadAsset("assets/tux.png")

// orcaImg is the user's own hacking-distro logo, shown on the "You" node's
// laptop screen the same way Tux/the Windows flag sit on theirs.
var orcaImg = mustLoadAsset("assets/orca.png")

func mustLoadAsset(name string) image.Image {
	b, err := assetFS.ReadFile(name)
	if err != nil {
		return nil
	}
	img, _, err := image.Decode(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	return img
}

// resizeRGBA scales src to exactly w x h pixels using bilinear sampling,
// preserving alpha. w/h are expected >= 1.
func resizeRGBA(src image.Image, w, h int) *image.RGBA {
	sb := src.Bounds()
	sw, sh := sb.Dx(), sb.Dy()
	dst := image.NewRGBA(image.Rect(0, 0, w, h))
	if sw == 0 || sh == 0 || w == 0 || h == 0 {
		return dst
	}
	xRatio := float64(sw) / float64(w)
	yRatio := float64(sh) / float64(h)
	at := func(x, y int) (float64, float64, float64, float64) {
		if x < 0 {
			x = 0
		}
		if x >= sw {
			x = sw - 1
		}
		if y < 0 {
			y = 0
		}
		if y >= sh {
			y = sh - 1
		}
		r, g, b, a := src.At(sb.Min.X+x, sb.Min.Y+y).RGBA()
		return float64(r >> 8), float64(g >> 8), float64(b >> 8), float64(a >> 8)
	}
	for dy := 0; dy < h; dy++ {
		sy := (float64(dy)+0.5)*yRatio - 0.5
		y0 := int(math.Floor(sy))
		fy := sy - float64(y0)
		for dx := 0; dx < w; dx++ {
			sx := (float64(dx)+0.5)*xRatio - 0.5
			x0 := int(math.Floor(sx))
			fx := sx - float64(x0)
			r00, g00, b00, a00 := at(x0, y0)
			r10, g10, b10, a10 := at(x0+1, y0)
			r01, g01, b01, a01 := at(x0, y0+1)
			r11, g11, b11, a11 := at(x0+1, y0+1)
			lerp := func(v00, v10, v01, v11 float64) float64 {
				top := v00 + (v10-v00)*fx
				bot := v01 + (v11-v01)*fx
				return top + (bot-top)*fy
			}
			r := lerp(r00, r10, r01, r11)
			g := lerp(g00, g10, g01, g11)
			b := lerp(b00, b10, b01, b11)
			a := lerp(a00, a10, a01, a11)
			dst.SetRGBA(dx, dy, color.RGBA{R: uint8(r), G: uint8(g), B: uint8(b), A: uint8(a)})
		}
	}
	return dst
}

// DrawImage draws img (typically an embedded asset) scaled to fit within
// (w, h) pixels - preserving aspect ratio, centred, padded with transparency
// - at top-left (x, y) on the canvas. Respects c.alpha the same way solid
// fills do (see col()), so it dims correctly for unconfirmed hosts.
func (c *Canvas) DrawImage(img image.Image, x, y, w, h float64) {
	if img == nil || w <= 0 || h <= 0 {
		return
	}
	sb := img.Bounds()
	sw, sh := float64(sb.Dx()), float64(sb.Dy())
	if sw == 0 || sh == 0 {
		return
	}
	scale := math.Min(w/sw, h/sh)
	dw, dh := int(math.Round(sw*scale)), int(math.Round(sh*scale))
	if dw < 1 {
		dw = 1
	}
	if dh < 1 {
		dh = 1
	}
	resized := resizeRGBA(img, dw, dh)
	if c.alpha < 1 {
		for i := 3; i < len(resized.Pix); i += 4 {
			resized.Pix[i] = uint8(float64(resized.Pix[i]) * c.alpha)
		}
	}
	ox := int(math.Round(x + (w-float64(dw))/2))
	oy := int(math.Round(y + (h-float64(dh))/2))
	draw.Draw(c.Img, image.Rect(ox, oy, ox+dw, oy+dh), resized, image.Point{}, draw.Over)
}

// (g ig) image draws an embedded image inside the icon's own design-grid
// box (x, y, w, h in 0..64 design units), same convention as rect/rr/circ.
func (g ig) image(img image.Image, x, y, w, h float64) {
	g.c.DrawImage(img, g.X(x), g.Y(y), w*g.k, h*g.k)
}
