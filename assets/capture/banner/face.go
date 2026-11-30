// ABOUTME: Shapes the hound's frown and growl by moving points inside the traced outline.
// ABOUTME: Live SVG paths and frozen review frames share the same poses and easing.

package main

import (
	"fmt"
	"math"
	"strings"
)

// facePose gives the brow and lip positions and the muzzle's vertical tremor in icon pixels.
type facePose struct {
	second              float64
	frown, lift, rumble float64
}

func facePoses() []facePose {
	poses := []facePose{
		{second: 0},
		{second: paneScrollStop},
		{second: 7.05, frown: .6},
		{second: kevHighlighted, frown: 1, lift: 1},
	}
	// Alternating extremes every tenth of a second give a five-Hz tremor.
	for i := 1; kevHighlighted+float64(i)/10 < kevHoldEnd; i++ {
		rumble := -8.0
		if i%2 == 0 {
			rumble = -rumble
		}
		poses = append(poses, facePose{second: kevHighlighted + float64(i)/10, frown: 1, lift: 1, rumble: rumble})
	}
	return append(poses,
		facePose{second: kevHoldEnd, frown: 1, lift: 1},
		facePose{second: kevFadeEnd, frown: 1},
		facePose{second: 10.85},
		facePose{second: period},
	)
}

// smooth ramps between zero and one with flat ends. It also matches the SVG's key spline,
// whose x controls are one third and two thirds.
func smooth(t float64) float64 {
	t = min(1, max(0, t))
	return t * t * (3 - 2*t)
}

func poseAt(poses []facePose, second float64) facePose {
	second = math.Mod(second, period)
	for i := 1; i < len(poses); i++ {
		a, b := poses[i-1], poses[i]
		if second <= b.second {
			t := smooth((second - a.second) / (b.second - a.second))
			return facePose{
				second: second,
				frown:  a.frown + t*(b.frown-a.frown),
				lift:   a.lift + t*(b.lift-a.lift),
				rumble: a.rumble + t*(b.rumble-a.rumble),
			}
		}
	}
	return poses[len(poses)-1]
}

func headPoint(p point, pose facePose) point {
	// The inner ends of the brows dip toward the bridge. The outer edges of the
	// face and the ears lie outside the influence of these weights.
	inward := 1.0
	if p.X > 512 {
		inward = -1
	}
	fromCenter := math.Abs(p.X - 512)
	brow := smooth((129-fromCenter)/96) * smooth((p.Y-245)/45) * smooth((450-p.Y)/85)
	nose := smooth((p.Y-485)/45) * smooth((688-p.Y)/85) * smooth((130-fromCenter)/69)
	lip := smooth((p.Y-630)/62) * smooth((112-fromCenter)/26)
	p.X += inward*9*brow*pose.frown + (p.X-512)*.12*lip*pose.lift
	p.Y += 26*brow*pose.frown - (33*nose+36*lip)*pose.lift + (.55*nose+.85*lip)*pose.rumble
	return p
}

// The lower jaw extends under both jowls, with enough overlap to stay joined
// at both extremes of the growl.
var lowerJaw = []point{
	{390, 743}, {428, 746}, {474, 756}, {512, 759}, {550, 756}, {596, 746}, {634, 743},
	{636, 759}, {602, 766}, {556, 777}, {512, 783}, {468, 777}, {422, 766}, {388, 759},
}

func jawPoint(p point, pose facePose) point {
	p.Y += 4*pose.lift + .72*pose.rumble
	return p
}

// facePath draws a continuous path in every pose, with the same point order for interpolation.
func facePath(b *strings.Builder, shape []point, poses []facePose, at float64, move func(point, facePose) point) {
	pathAt := func(pose facePose) string {
		points := make([]point, len(shape))
		for i, p := range shape {
			points[i] = move(p, pose)
		}
		return pathData(points)
	}
	if at >= 0 {
		fmt.Fprintf(b, `<path d="%s"/>`, pathAt(poseAt(poses, at)))
		return
	}

	times := make([]string, 0, len(poses))
	paths := make([]string, 0, len(poses))
	for _, pose := range poses {
		times = append(times, fmt.Sprintf("%.6f", pose.second/period))
		paths = append(paths, pathAt(pose))
	}
	const spline = ".333333 0 .666667 1"
	splines := strings.Repeat(spline+";", len(poses)-2) + spline
	fmt.Fprintf(b, `<path d="%s"><animate attributeName="d" dur="%.0fs" repeatCount="indefinite" calcMode="spline" keyTimes="%s" keySplines="%s" values="%s"/></path>`,
		paths[0], period, strings.Join(times, ";"), splines, strings.Join(paths, ";"))
}
