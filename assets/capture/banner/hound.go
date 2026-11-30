// ABOUTME: Traces the hound from assets/icon.png and draws its face as SVG.
// ABOUTME: Clips the moving pupils behind the head and keeps a resting face for reduced motion.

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

func pathData(points []point) string {
	var b strings.Builder
	for i, p := range points {
		if i == 0 {
			fmt.Fprintf(&b, "M%.0f %.0f", p.X, p.Y)
		} else {
			fmt.Fprintf(&b, "L%.0f %.0f", p.X, p.Y)
		}
	}
	b.WriteString("Z")
	return b.String()
}

// houndSVG places the traced icon and draws the pupils behind the face so the slits trim the gaze.
func houndSVG(hd hound, x, y, scale, at float64) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<g transform="translate(%.1f %.1f) scale(%.4f)" fill="%s">`, x, y, scale, iconColor)
	for i, pupil := range hd.pupils {
		// The ellipses cover the slits without reaching the cheek folds.
		cx := (pupil.MinX + pupil.MaxX) / 2
		fmt.Fprintf(&b, `<clipPath id="hound-eye-%d"><ellipse cx="%.0f" cy="376" rx="60" ry="29"/></clipPath>`, i, cx)
		fmt.Fprintf(&b, `<g clip-path="url(#hound-eye-%d)"><path class="hound-pupil" d="%s"/></g>`, i, pathData(pupil.Points))
	}
	b.WriteString(`<g class="hound-still"><path d="` + pathData(hd.head.Points) + `"/>`)
	for _, island := range hd.islands {
		b.WriteString(`<path d="` + pathData(island.Points) + `"/>`)
	}
	b.WriteString(`</g><g class="hound-reaction">`)
	poses := facePoses()
	facePath(&b, hd.head, poses, at, headPoint)
	for _, island := range hd.islands {
		facePath(&b, island, poses, at, chinPoint)
	}
	b.WriteString(`</g></g>`)
	return b.String()
}
