// ABOUTME: Traces assets/icon.png, a flat two-tone hound, into closed polygons: the head's outline, the features cut out of it
// ABOUTME: and the islands inside those features, so the banner can draw and move each part as a vector shape.

package main

import (
	"fmt"
	"image/png"
	"math"
	"os"
)

type point struct{ X, Y float64 }

// loop is one closed boundary between the rose head and the dark background colour, in the icon's pixels.
type loop struct {
	Points                 []point
	Rose                   bool // the rose side is inside the loop
	MinX, MinY, MaxX, MaxY float64
	Area                   float64
}

// roseMask reads the icon and marks each pixel nearer the head's rose than the background's near-black.
func roseMask(path string) ([][]bool, int, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, 0, err
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("%s: %w", path, err)
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	mask := make([][]bool, h)
	for y := range h {
		mask[y] = make([]bool, w)
		for x := range w {
			r, g, bl, _ := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			mask[y][x] = dist(r, g, bl, 0xB0, 0x5F, 0x5F) < dist(r, g, bl, 0x1F, 0x1E, 0x1D)
		}
	}
	return mask, w, h, nil
}

func dist(r, g, b uint32, R, G, B float64) float64 {
	dr, dg, db := float64(r>>8)-R, float64(g>>8)-G, float64(b>>8)-B
	return dr*dr + dg*dg + db*db
}

// traceLoops follows every edge between a rose pixel and a dark one (or the image's border), keeping the rose pixel on
// the left, and links the edges into closed loops along pixel corners.
func traceLoops(mask [][]bool, w, h int) []loop {
	rose := func(x, y int) bool { return x >= 0 && y >= 0 && x < w && y < h && mask[y][x] }
	type corner struct{ x, y int }
	next := map[corner][]corner{}
	add := func(a, b corner) { next[a] = append(next[a], b) }
	for y := 0; y <= h; y++ {
		for x := 0; x <= w; x++ {
			// Horizontal edge between pixel (x, y-1) above and (x, y) below.
			if x < w && rose(x, y-1) != rose(x, y) {
				if rose(x, y) {
					add(corner{x + 1, y}, corner{x, y})
				} else {
					add(corner{x, y}, corner{x + 1, y})
				}
			}
			// Vertical edge between pixel (x-1, y) on the left and (x, y) on the right.
			if y < h && rose(x-1, y) != rose(x, y) {
				if rose(x, y) {
					add(corner{x, y}, corner{x, y + 1})
				} else {
					add(corner{x, y + 1}, corner{x, y})
				}
			}
		}
	}
	// At a corner where two loops touch diagonally, take the sharpest right turn, so diagonal neighbours stay apart.
	turnRank := func(dx, dy, ex, ey int) int {
		switch cross := dx*ey - dy*ex; {
		case cross > 0:
			return 0 // right turn in image coordinates, y down
		case cross == 0 && dx == ex && dy == ey:
			return 1
		default:
			return 2
		}
	}
	var loops []loop
	for len(next) > 0 {
		// Start each loop at its top-left corner, so the same icon always traces to the same points.
		start := corner{math.MaxInt, math.MaxInt}
		for c := range next {
			if c.y < start.y || (c.y == start.y && c.x < start.x) {
				start = c
			}
		}
		var pts []point
		prev, at := start, start
		first := true
		for {
			outs := next[at]
			if len(outs) == 0 {
				break
			}
			choice := 0
			if !first && len(outs) > 1 {
				dx, dy := at.x-prev.x, at.y-prev.y
				best := 3
				for i, o := range outs {
					if r := turnRank(dx, dy, o.x-at.x, o.y-at.y); r < best {
						best, choice = r, i
					}
				}
			}
			to := outs[choice]
			outs = append(outs[:choice:choice], outs[choice+1:]...)
			if len(outs) == 0 {
				delete(next, at)
			} else {
				next[at] = outs
			}
			pts = append(pts, point{float64(at.x), float64(at.y)})
			prev, at, first = at, to, false
			if at == start {
				break
			}
		}
		l := loop{Points: simplify(pts, 1.4)}
		l.Area = area(l.Points)
		l.Rose = l.Area < 0
		l.Area = math.Abs(l.Area)
		l.MinX, l.MinY, l.MaxX, l.MaxY = math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
		for _, p := range l.Points {
			l.MinX, l.MinY = math.Min(l.MinX, p.X), math.Min(l.MinY, p.Y)
			l.MaxX, l.MaxY = math.Max(l.MaxX, p.X), math.Max(l.MaxY, p.Y)
		}
		if l.Area >= 30 {
			loops = append(loops, l)
		}
	}
	return loops
}

func area(pts []point) float64 {
	s := 0.0
	for i := range pts {
		a, b := pts[i], pts[(i+1)%len(pts)]
		s += a.X*b.Y - b.X*a.Y
	}
	return s / 2
}

// simplify drops points of a closed polygon that lie within eps of the line through their neighbours (Ramer-Douglas-Peucker).
func simplify(pts []point, eps float64) []point {
	if len(pts) < 4 {
		return pts
	}
	far := 0
	for i := range pts {
		if math.Hypot(pts[i].X-pts[0].X, pts[i].Y-pts[0].Y) > math.Hypot(pts[far].X-pts[0].X, pts[far].Y-pts[0].Y) {
			far = i
		}
	}
	a := rdp(pts[:far+1], eps)
	b := rdp(append(append([]point{}, pts[far:]...), pts[0]), eps)
	return append(a[:len(a)-1], b[:len(b)-1]...)
}

func rdp(pts []point, eps float64) []point {
	if len(pts) < 3 {
		return pts
	}
	first, last := pts[0], pts[len(pts)-1]
	index, worst := 0, 0.0
	for i := 1; i < len(pts)-1; i++ {
		if d := lineDistance(pts[i], first, last); d > worst {
			index, worst = i, d
		}
	}
	if worst <= eps {
		return []point{first, last}
	}
	left := rdp(pts[:index+1], eps)
	return append(left[:len(left)-1], rdp(pts[index:], eps)...)
}

func lineDistance(p, a, b point) float64 {
	dx, dy := b.X-a.X, b.Y-a.Y
	length := math.Hypot(dx, dy)
	if length == 0 {
		return math.Hypot(p.X-a.X, p.Y-a.Y)
	}
	return math.Abs(dy*p.X-dx*p.Y+b.X*a.Y-b.Y*a.X) / length
}
