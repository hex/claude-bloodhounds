// ABOUTME: The hound from assets/icon.png as SVG: its traced outline and islands, split into parts that move, and the
// ABOUTME: classes main.go animates: eyes that follow the rows, a sniff, perked ears, a furrowed brow, a blink.

package main

import (
	"fmt"
	"sort"
	"strings"
)

const iconColor, tileColor = "#b05f5f", "#2a2826"

// hound holds the traced shapes in the icon's 1024-pixel space.
type hound struct {
	head    loop   // the rose outline, features cut into it
	pupils  []loop // the two rose half discs inside the eye slits, left first
	islands []loop // every other rose island, such as the chin
}

func traceHound(path string) (hound, error) {
	mask, w, h, err := roseMask(path)
	if err != nil {
		return hound{}, err
	}
	loops := traceLoops(mask, w, h)
	sort.Slice(loops, func(i, j int) bool { return loops[i].Area > loops[j].Area })
	if len(loops) < 3 || !loops[0].Rose {
		return hound{}, fmt.Errorf("%s does not trace to a head with islands: %d loops", path, len(loops))
	}
	var hd hound
	hd.head = loops[0]
	for _, l := range loops[1:] {
		if !l.Rose {
			return hound{}, fmt.Errorf("%s traces to a hole at (%.0f, %.0f) that is not a feature cut into the head", path, l.MinX, l.MinY)
		}
		cy := (l.MinY + l.MaxY) / 2
		if cy > 340 && cy < 410 && l.Area < 2000 {
			hd.pupils = append(hd.pupils, l)
		} else {
			hd.islands = append(hd.islands, l)
		}
	}
	if len(hd.pupils) != 2 {
		return hound{}, fmt.Errorf("%s: expected two pupils inside the eyes, found %d", path, len(hd.pupils))
	}
	sort.Slice(hd.pupils, func(i, j int) bool { return hd.pupils[i].MinX < hd.pupils[j].MinX })
	return hd, nil
}

func pathData(l loop) string {
	var b strings.Builder
	for i, p := range l.Points {
		if i == 0 {
			fmt.Fprintf(&b, "M%.0f %.0f", p.X, p.Y)
		} else {
			fmt.Fprintf(&b, "L%.0f %.0f", p.X, p.Y)
		}
	}
	b.WriteString("Z")
	return b.String()
}

// Parts in the icon's pixels, measured from the trace: eyes, nose, brow and the two ears with the points they swing on.
var (
	eyes     = [2][4]float64{{380, 376, 60, 32}, {631, 376, 60, 32}} // centre x, centre y, radius x, radius y
	nose     = [3]float64{512, 600, 96}                              // centre x, centre y, radius
	brow     = [4]float64{455, 270, 115, 95}                         // x, y, width, height; its top edge lies on plain rose
	earLeft  = "100,320 312,320 312,930 100,930"
	earRight = "712,320 924,320 924,930 712,930"
	// The head keeps a strip 3 pixels wide under each ear's inner and top edges, so no seam shows between the head and the ear.
	earLeftCut  = "100,323 309,323 309,930 100,930"
	earRightCut = "715,323 924,323 924,930 715,930"
	pivotLeft   = [2]float64{300, 360}
	pivotRight  = [2]float64{724, 360}
)

// houndSVG draws the hound on its tile, scale times the icon's size, with its top left at (x, y).
func houndSVG(hd hound, x, y, scale float64) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<g transform="translate(%.1f %.1f) scale(%.4f)">`, x, y, scale)
	b.WriteString(`<defs><path id="head" d="` + pathData(hd.head) + `"/>`)
	fmt.Fprintf(&b, `<clipPath id="ear-l"><polygon points="%s"/></clipPath><clipPath id="ear-r"><polygon points="%s"/></clipPath>`, earLeft, earRight)
	fmt.Fprintf(&b, `<mask id="no-ears" maskUnits="userSpaceOnUse" x="0" y="0" width="1024" height="1024"><rect width="1024" height="1024" fill="#fff"/><polygon points="%s"/><polygon points="%s"/></mask>`, earLeftCut, earRightCut)
	fmt.Fprintf(&b, `<clipPath id="nose"><circle cx="%.0f" cy="%.0f" r="%.0f"/></clipPath>`, nose[0], nose[1], nose[2])
	fmt.Fprintf(&b, `<clipPath id="brow"><rect x="%.0f" y="%.0f" width="%.0f" height="%.0f"/></clipPath>`, brow[0], brow[1], brow[2], brow[3])
	for i, e := range eyes {
		fmt.Fprintf(&b, `<clipPath id="eye%d"><ellipse cx="%.0f" cy="%.0f" rx="%.0f" ry="%.0f"/></clipPath>`, i, e[0], e[1], e[2], e[3])
	}
	b.WriteString(`</defs>`)
	fmt.Fprintf(&b, `<rect x="4" y="4" width="1016" height="1016" rx="200" fill="%s" stroke="%s" stroke-opacity=".45" stroke-width="8"/>`, tileColor, iconColor)
	fmt.Fprintf(&b, `<g fill="%s">`, iconColor)
	b.WriteString(`<use href="#head" mask="url(#no-ears)"/>`)
	b.WriteString(`<g class="hp ear-l"><use href="#head" clip-path="url(#ear-l)"/></g>`)
	b.WriteString(`<g class="hp ear-r"><use href="#head" clip-path="url(#ear-r)"/></g>`)
	b.WriteString(`<g class="hp brow"><use href="#head" clip-path="url(#brow)"/></g>`)
	b.WriteString(`<g class="hp sniff"><use href="#head" clip-path="url(#nose)"/>`)
	for _, l := range hd.islands {
		if (l.MinY+l.MaxY)/2 > nose[1]-nose[2] && (l.MinY+l.MaxY)/2 < nose[1]+nose[2] {
			b.WriteString(`<path d="` + pathData(l) + `"/>`)
		}
	}
	b.WriteString(`</g>`)
	for _, l := range hd.islands {
		if !((l.MinY+l.MaxY)/2 > nose[1]-nose[2] && (l.MinY+l.MaxY)/2 < nose[1]+nose[2]) {
			b.WriteString(`<path d="` + pathData(l) + `"/>`)
		}
	}
	for i, l := range hd.pupils {
		e := eyes[i]
		fmt.Fprintf(&b, `<g clip-path="url(#eye%d)"><path class="hp pupil" d="%s"/><rect class="hp lid" x="%.0f" y="%.0f" width="%.0f" height="%.0f"/></g>`,
			i, pathData(l), e[0]-e[2], e[1]-e[3], 2*e[2], 2*e[3])
	}
	b.WriteString(`</g></g>`)
	return b.String()
}

// origin is a point of the icon as a transform-origin in percent of the head's box, which is the fill box of every
// part that draws the head through a clip.
func (hd hound) origin(x, y float64) string {
	return fmt.Sprintf("%.2f%% %.2f%%", 100*(x-hd.head.MinX)/(hd.head.MaxX-hd.head.MinX), 100*(y-hd.head.MinY)/(hd.head.MaxY-hd.head.MinY))
}
