// ABOUTME: Traces the hound from assets/icon.png and draws its face as SVG.
// ABOUTME: Draws the downward gaze in the original eye slits and keeps the traced face for reduced motion.

package main

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

const iconColor = "#b05f5f"

// hound holds the traced shapes in the icon's 1024-pixel space.
type hound struct {
	head   loop   // the rose outline, features cut into it
	chin   loop   // the rose island below the mouth
	pupils []loop // the two rose half discs inside the eye slits, left first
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
			continue
		}
		if len(hd.chin.Points) != 0 {
			return hound{}, fmt.Errorf("%s: expected one chin below the mouth", path)
		}
		hd.chin = l
	}
	if len(hd.pupils) != 2 {
		return hound{}, fmt.Errorf("%s: expected two pupils inside the eyes, found %d", path, len(hd.pupils))
	}
	if len(hd.chin.Points) != len(growlJaw) {
		return hound{}, fmt.Errorf("%s: expected a chin with %d points, found %d", path, len(growlJaw), len(hd.chin.Points))
	}
	sort.Slice(hd.pupils, func(i, j int) bool { return hd.pupils[i].MinX < hd.pupils[j].MinX })
	return hd, nil
}

func pathData(points []point) string {
	var b strings.Builder
	var prevX, prevY int
	// A single relative line command covers every point after the move.
	for i, p := range points {
		x, y := int(math.Round(p.X)), int(math.Round(p.Y))
		if i == 0 {
			fmt.Fprintf(&b, "M%d %dl", x, y)
		} else {
			// A minus sign also separates adjacent SVG coordinates.
			for _, delta := range [...]int{x - prevX, y - prevY} {
				if delta >= 0 {
					b.WriteByte(' ')
				}
				fmt.Fprint(&b, delta)
			}
		}
		prevX, prevY = x, y
	}
	b.WriteByte('Z')
	return b.String()
}

func houndSVG(hd hound, x, y, scale, at float64, gaze scalarAnimation) string {
	var b strings.Builder
	fmt.Fprintf(&b, `<g transform="translate(%.1f %.1f) scale(%.4f)" fill="%s"><g class="hound-still">`, x, y, scale, iconColor)
	fmt.Fprintf(&b, `<path d="%s"/><path d="%s"/>`, pathData(hd.head.Points), pathData(hd.chin.Points))
	for _, pupil := range hd.pupils {
		fmt.Fprintf(&b, `<path d="%s"/>`, pathData(pupil.Points))
	}
	b.WriteString(`</g><g class="hound-reaction">`)
	growling := facePoses(true)
	facePath(&b, hd.head.Points, at, growling, func(_ int, p point, pose facePose) point {
		return headPoint(p, pose)
	})
	facePath(&b, hd.chin.Points, at, growling, func(i int, p point, pose facePose) point {
		target := growlJaw[i]
		p.X += (target.X - p.X) * pose.frown
		p.Y += (target.Y-p.Y)*pose.frown + 4*pose.lift + .72*pose.rumble
		return p
	})
	gazeAttrs, gazeAnim := gaze.svg(at)
	fmt.Fprintf(&b, `<g class="hound-pupils"%s>%s`, gazeAttrs, gazeAnim)
	steady := facePoses(false)
	for _, pupil := range hd.pupils {
		cx, cy := (pupil.MinX+pupil.MaxX)/2, (pupil.MinY+pupil.MaxY)/2
		facePath(&b, pupil.Points, at, steady, func(_ int, p point, pose facePose) point {
			p.X = cx + (p.X-cx)*(1-.24*pose.gaze)
			p.Y = cy + (p.Y-cy)*(1-.50*pose.gaze) + 16*pose.gaze
			return p
		})
	}
	b.WriteString(`</g></g></g>`)
	return b.String()
}
