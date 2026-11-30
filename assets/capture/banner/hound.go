// ABOUTME: The hound from assets/icon.png as SVG: its traced outline, its islands and its two pupils, each pupil with a
// ABOUTME: glint main.go fades in once while the banner highlights the KEV row.

package main

import (
	"fmt"
	"sort"
	"strings"
)

const iconColor = "#b05f5f"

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

// houndSVG draws the hound, scale times the icon's size, with its top left at (x, y). It draws no background: the
// banner's top band is the icon's own dark.
func houndSVG(hd hound, x, y, scale float64) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<g transform="translate(%.1f %.1f) scale(%.4f)" fill="%s">`, x, y, scale, iconColor)
	b.WriteString(`<path d="` + pathData(hd.head) + `"/>`)
	for _, l := range append(append([]loop{}, hd.islands...), hd.pupils...) {
		b.WriteString(`<path d="` + pathData(l) + `"/>`)
	}
	// A glint sits on the upper part of each pupil.
	for _, p := range hd.pupils {
		w, h := p.MaxX-p.MinX, p.MaxY-p.MinY
		fmt.Fprintf(&b, `<circle class="glint" cx="%.0f" cy="%.0f" r="14"/>`, p.MinX+0.38*w, p.MinY+0.3*h)
	}
	b.WriteString(`</g>`)
	return b.String()
}
