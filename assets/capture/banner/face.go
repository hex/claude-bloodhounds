// ABOUTME: Shapes the hound's downward nod, frown, and growl. The head rises in one motion after the match.
// ABOUTME: The growl repeats a short muzzle motion inside each banner loop.

package main

import (
	"fmt"
	"math"
	"strings"
)

const tremorPeriod = .2

type facePose struct {
	second                         float64
	dip, gaze, frown, lift, rumble float64
}

var facePoses = []facePose{
	{second: 0},
	{second: paneScrollStart},
	{second: 5.2, dip: 1, gaze: .39},
	{second: paneScrollStop, dip: 1, gaze: 1},
	{second: 7.05, dip: 1, gaze: 1, frown: .6},
	{second: kevHighlighted, dip: 1, gaze: 1, frown: 1, lift: 1},
	{second: kevHoldEnd, dip: 1, gaze: 1, frown: 1, lift: 1},
	{second: 10.85},
	{second: period},
}

var tremorPoses = []facePose{
	{second: 0, dip: 1, gaze: 1, frown: 1, lift: 1},
	{second: .05, dip: 1, gaze: 1, frown: 1, lift: 1, rumble: -9},
	{second: .15, dip: 1, gaze: 1, frown: 1, lift: 1, rumble: 9},
	{second: tremorPeriod, dip: 1, gaze: 1, frown: 1, lift: 1},
}

// smooth ramps between zero and one with flat ends. The SVG key spline uses
// x controls at one third and two thirds to follow the same curve.
func smooth(t float64) float64 {
	t = min(1, max(0, t))
	return t * t * (3 - 2*t)
}

func poseAt(poses []facePose, second float64) facePose {
	for i := 1; i < len(poses); i++ {
		a, b := poses[i-1], poses[i]
		if second <= b.second {
			t := smooth((second - a.second) / (b.second - a.second))
			return facePose{
				dip:    a.dip + t*(b.dip-a.dip),
				gaze:   a.gaze + t*(b.gaze-a.gaze),
				frown:  a.frown + t*(b.frown-a.frown),
				lift:   a.lift + t*(b.lift-a.lift),
				rumble: a.rumble + t*(b.rumble-a.rumble),
			}
		}
	}
	return poses[len(poses)-1]
}

func headPoint(p point, pose facePose) point {
	inward := 1.0
	if p.X > 512 {
		inward = -1
	}
	fromCenter := math.Abs(p.X - 512)
	brow := smooth((129-fromCenter)/96) * smooth((p.Y-245)/45) * smooth((450-p.Y)/85)
	// The lid weights reach the upper slit edges and leave the lower rims in place.
	lid := smooth((166-fromCenter)/40) * smooth((fromCenter-35)/38) *
		smooth((p.Y-327)/20) * smooth((375-p.Y)/21)
	nose := smooth((p.Y-485)/45) * smooth((688-p.Y)/85) * smooth((130-fromCenter)/69)
	lip := smooth((p.Y-630)/62) * smooth((112-fromCenter)/26) * smooth((791-p.Y)/64)
	// Ease the two sharp turns where the lower lids meet the cheek stripes.
	if p.Y == 404 && (p.X == 434 || p.X == 591) {
		p.X -= inward * 11 * pose.frown
	}
	p.X += inward*9*brow*pose.frown + (p.X-512)*.12*lip*pose.lift
	p.Y += 9*lid*pose.gaze + 26*brow*pose.frown - (33*nose+36*lip)*pose.lift + (.55*nose+.85*lip)*pose.rumble
	return p
}

// growlJaw follows the traced chin's point order, starting at the top center
// and running down the left side. Its ends overlap both jowls.
var growlJaw = [...]point{
	{512, 751}, {463, 748}, {432, 743}, {397, 738}, {397, 751},
	{428, 779}, {596, 779}, {627, 751}, {627, 738}, {561, 748},
}

// dippedPoint keeps the crown high while the features move down, exposing
// more forehead. The projection tapers toward the sides and ear tips.
func dippedPoint(p point, dip float64) point {
	front := 1 - .38*smooth((math.Abs(p.X-512)-112)/245)
	depth := smooth((p.Y-125)/265) * (1 - .65*smooth((p.Y-580)/320))
	p.Y += dip * (14 + 88*front*depth)
	return p
}

func facePath(b *strings.Builder, shape []point, at float64, tremorID string, move func(int, point, facePose) point) {
	pathAt := func(pose facePose) string {
		points := make([]point, len(shape))
		for i, p := range shape {
			points[i] = dippedPoint(move(i, p, pose), pose.dip)
		}
		return pathData(points)
	}
	if at >= 0 {
		second := math.Mod(at, period)
		pose := poseAt(facePoses, second)
		if tremorID != "" && second >= kevHighlighted && second < kevHoldEnd {
			pose = poseAt(tremorPoses, math.Mod(second-kevHighlighted, tremorPeriod))
		}
		fmt.Fprintf(b, `<path d="%s"/>`, pathAt(pose))
		return
	}

	fmt.Fprintf(b, `<path d="%s">`, pathData(shape))
	writeMorph(b, facePoses, period, `repeatCount="indefinite"`, pathAt)
	if tremorID != "" {
		hold := kevHoldEnd - kevHighlighted
		// Restart this burst one banner period after its last start.
		timing := fmt.Sprintf(`id="%s" begin="%.2fs;%s.end+%.2fs" repeatCount="%.0f"`,
			tremorID, kevHighlighted, tremorID, period-hold, hold/tremorPeriod)
		writeMorph(b, tremorPoses, tremorPeriod, timing, pathAt)
	}
	b.WriteString(`</path>`)
}

func writeMorph(b *strings.Builder, poses []facePose, duration float64, timing string, pathAt func(facePose) string) {
	times := make([]string, 0, len(poses))
	paths := make([]string, 0, len(poses))
	for _, pose := range poses {
		times = append(times, fmt.Sprintf("%.6f", pose.second/duration))
		paths = append(paths, pathAt(pose))
	}
	const spline = ".333333 0 .666667 1"
	splines := strings.Repeat(spline+";", len(poses)-2) + spline
	fmt.Fprintf(b, `<animate attributeName="d" dur="%gs" %s calcMode="spline" keyTimes="%s" keySplines="%s" values="%s"/>`,
		duration, timing, strings.Join(times, ";"), splines, strings.Join(paths, ";"))
}
