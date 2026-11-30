// ABOUTME: Projects the hound's downward pitch, downcast lids, and growl. The head rises in one motion after the match.
// ABOUTME: The muzzle tremor ramps in and out around its steady cycles.

package main

import (
	"fmt"
	"math"
	"strings"
)

const (
	fullPitch    = 23.0 // degrees
	tremorPeriod = .2
	tremorCycles = int((kevHoldEnd - kevHighlighted) / tremorPeriod)
	fullRumble   = 9.0
)

type facePose struct {
	second                           float64
	pitch, gaze, frown, lift, rumble float64
}

func facePoses(tremble bool) []facePose {
	poses := []facePose{
		{second: 0},
		{second: paneScrollStart},
		{second: 5.2, pitch: fullPitch, gaze: 1},
		{second: paneScrollStop, pitch: fullPitch, gaze: 1},
		growlPose(kevHighlighted, 0),
	}
	if tremble {
		for cycle := range tremorCycles {
			start := kevHighlighted + float64(cycle)*tremorPeriod
			up, down := fullRumble, fullRumble
			switch cycle {
			case 0:
				up, down = .12*fullRumble, .75*fullRumble
			case tremorCycles - 1:
				up, down = .75*fullRumble, .12*fullRumble
			}
			poses = append(poses, growlPose(start+.05, -up), growlPose(start+.15, down))
			// Keep the neutral keyframes on either side of the steady tremor.
			if cycle == 0 || cycle == tremorCycles-2 {
				poses = append(poses, growlPose(start+tremorPeriod, 0))
			}
		}
	}
	return append(poses, growlPose(kevHoldEnd, 0), facePose{second: 10.85}, facePose{second: period})
}

func growlPose(second, rumble float64) facePose {
	return facePose{second: second, pitch: fullPitch, gaze: 1, frown: 1, lift: 1, rumble: rumble}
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
				pitch:  a.pitch + t*(b.pitch-a.pitch),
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
	if p == (point{599, 421}) {
		p.X += 7 * pose.frown
	}
	// The lower jowls follow the chin so the join stays even during the tremor.
	jowl := smooth((p.Y-710)/72) * smooth((148-fromCenter)/37)
	p.X += inward*9*brow*pose.frown + (p.X-512)*.12*lip*pose.lift
	p.Y += 16*lid*pose.gaze + (26*brow-8*jowl)*pose.frown - (33*nose+36*lip)*pose.lift
	p.Y += (.55*nose + max(.85*lip, .72*jowl)) * pose.rumble
	return p
}

// growlJaw follows the traced chin's point order, starting at the top center
// and running down the left side. Its ends overlap both jowls.
var growlJaw = [...]point{
	{512, 751}, {463, 748}, {432, 743}, {400, 738}, {399, 746},
	{432, 778}, {592, 778}, {627, 746}, {627, 738}, {561, 748},
}

// pitchedPoint gives the trace shallow depth before rotating it around a
// horizontal axis. The ears turn less than the face and the muzzle stands out.
func pitchedPoint(p point, pitch float64) point {
	if pitch == 0 {
		return p
	}

	const centerX, axisY, camera = 512.0, 350.0, 2400.0
	across := math.Abs(p.X - centerX)
	face := 1 - smooth((across-110)/265)
	skull := 148 * face * smooth((p.Y-112)/228) * (1 - .64*smooth((p.Y-580)/400))
	muzzle := 100 * smooth((p.Y-395)/145) * (1 - .5*smooth((p.Y-670)/235)) * (1 - smooth((across-80)/130))
	depth := 30 + skull + muzzle
	ear := smooth((across-145)/215) * smooth((p.Y-300)/190)
	sin, cos := math.Sincos(pitch * math.Pi / 180 * (1 - .72*ear))

	// Reconstruct a point on the depth map so it projects onto the traced
	// position at rest, then pitch it and project it back onto the banner.
	restScale := (camera - depth) / camera
	x, y := (p.X-centerX)*restScale, (p.Y-axisY)*restScale
	turnedY := y*cos + depth*sin
	turnedDepth := depth*cos - y*sin
	scale := camera / (camera - turnedDepth)
	return point{centerX + x*scale, axisY + turnedY*scale}
}

func facePath(b *strings.Builder, shape []point, at float64, poses []facePose, move func(int, point, facePose) point) {
	pathAt := func(pose facePose) string {
		points := make([]point, len(shape))
		for i, p := range shape {
			points[i] = pitchedPoint(move(i, p, pose), pose.pitch)
		}
		return pathData(points)
	}
	if at >= 0 {
		fmt.Fprintf(b, `<path d="%s"/>`, pathAt(poseAt(poses, math.Mod(at, period))))
		return
	}

	// Keep one morph active for the whole loop. WebKit can show the static
	// path for a frame when a shorter morph on the same path ends.
	times := make([]string, 0, len(poses))
	paths := make([]string, 0, len(poses))
	for _, pose := range poses {
		times = append(times, fmt.Sprintf("%.6f", pose.second/period))
		paths = append(paths, pathAt(pose))
	}
	const spline = ".333333 0 .666667 1"
	splines := strings.Repeat(spline+";", len(poses)-2) + spline
	fmt.Fprintf(b, `<path d="%s"><animate attributeName="d" dur="%gs" repeatCount="indefinite" calcMode="spline" keyTimes="%s" keySplines="%s" values="%s"/></path>`,
		paths[0], period, strings.Join(times, ";"), splines, strings.Join(paths, ";"))
}
