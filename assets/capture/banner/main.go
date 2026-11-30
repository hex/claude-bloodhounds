// ABOUTME: Builds assets/banner.svg: the pane capture scrolling under the hound, which reads it, smells the KEV match and bays.
// ABOUTME: Run from the checkout root: go run ./assets/capture/banner [-at SECONDS -out FILE] (-at freezes one moment, for review).

package main

import (
	"flag"
	"fmt"
	"math"
	"os"
	"strings"
)

// scentColor is the hound's rose, lifted so the strands and waves show on the dark background; the light theme draws
// them in iconColor.
const scentColor = "#d0756d"

const (
	period  = 16.0 // seconds in one loop
	visible = 20   // terminal rows in view
	pad     = 24.0
	tile    = 196.0
)

func main() {
	at := flag.Float64("at", -1, "freeze the banner at this second of the loop, for review")
	out := flag.String("out", "assets/banner.svg", "the file to write")
	flag.Parse()
	outSet := false
	flag.Visit(func(f *flag.Flag) { outSet = outSet || f.Name == "out" })
	if *at >= 0 && !outSet {
		fmt.Fprintln(os.Stderr, "banner: -at needs -out, so a frozen frame never replaces assets/banner.svg")
		os.Exit(2)
	}
	if err := build(*at, *out); err != nil {
		fmt.Fprintln(os.Stderr, "banner:", err)
		os.Exit(1)
	}
}

func readScreen(name string) ([][]cell, error) {
	text, err := os.ReadFile("assets/capture/" + name + ".ansi")
	if err != nil {
		return nil, err
	}
	rows, err := parseScreen(string(text))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return rows, nil
}

// pct is a moment of the loop as a keyframe percentage.
func pct(seconds float64) string {
	return fmt.Sprintf("%.2f%%", 100*seconds/period)
}

// keyframes writes one @keyframes rule from moments and the declarations that hold at each.
func keyframes(name string, steps ...any) string {
	var b strings.Builder
	b.WriteString("@keyframes " + name + "{")
	for i := 0; i+1 < len(steps); i += 2 {
		b.WriteString(pct(steps[i].(float64)) + "{" + steps[i+1].(string) + "}")
	}
	b.WriteString("}")
	return b.String()
}

func build(at float64, out string) error {
	startDark, err := readScreen("start-dark")
	if err != nil {
		return err
	}
	startLight, err := readScreen("start-light")
	if err != nil {
		return err
	}
	paneDark, err := readScreen("pane-dark")
	if err != nil {
		return err
	}
	paneLight, err := readScreen("pane-light")
	if err != nil {
		return err
	}
	hd, err := traceHound("assets/icon.png")
	if err != nil {
		return err
	}
	kevRow, kevCol, err := rowOf(paneDark, "IN KEV")
	if err != nil {
		return err
	}

	width := 2*pad + 120*cellWidth
	termTop := 16 + tile + 22
	titleBar := 30.0
	textTop := termTop + titleBar + 12
	height := textTop + visible*lineHeight + 14 + 16
	reading := 9 // the view row the KEV row stops on
	holdOffset := max(0, kevRow-reading)
	endOffset := max(0, len(paneDark)-visible)
	scale := tile / 1024
	houndX, houndY := (width-tile)/2, 16.0

	var pal palette
	start, err := screenSVG(&pal, startDark, startLight, pad, textTop)
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	pane, err := screenSVG(&pal, paneDark, paneLight, pad, textTop)
	if err != nil {
		return fmt.Errorf("pane: %w", err)
	}

	// Where the KEV row sits while the view holds on it, and where the nose is, in the banner's pixels.
	kevX := pad + float64(kevCol+3)*cellWidth
	kevY := textTop + float64(reading)*lineHeight + 3
	noseX, noseY := houndX+512*scale, houndY+612*scale
	mouthY := houndY + 760*scale

	var css strings.Builder
	fmt.Fprintf(&css, "text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:%dpx;white-space:pre}", fontSize)
	css.WriteString(pal.css())
	css.WriteString(".box{fill:none;stroke-width:1.1}")
	fmt.Fprintf(&css, ".bg{fill:%s}.frame{fill:none;stroke:#3a3836}.title{fill:#8a8580;font-size:12px}"+
		"@media(prefers-color-scheme:light){.bg{fill:%s}.frame{stroke:#d9d0c0}.title{fill:#8a8070}}", defaults["dark"][1], defaults["light"][1])
	css.WriteString(".hp{transform-box:fill-box}")
	anim := func(class, name, timing string) {
		fmt.Fprintf(&css, ".%s{animation:%s %.0fs %s infinite}", class, name, period, timing)
	}
	css.WriteString(".start{opacity:0}")
	css.WriteString(keyframes("start", 0.0, "opacity:1", 1.45, "opacity:1", 1.5, "opacity:0", period, "opacity:0"))
	anim("start", "start", "linear")
	// The view scrolls a whole row at a time, as a terminal does, so no row is ever cut in half.
	lineSteps := func(rows int) string { return fmt.Sprintf("animation-timing-function:steps(%d,end)", max(1, rows)) }
	off := func(rows int) string { return fmt.Sprintf("transform:translateY(%.0fpx)", -float64(rows)*lineHeight) }
	css.WriteString(keyframes("pane", 0.0, "opacity:0;"+off(0), 1.45, "opacity:0;"+off(0), 1.5, "opacity:1;"+off(0),
		3.0, off(0)+";"+lineSteps(holdOffset), 6.6, off(holdOffset), 10.2, off(holdOffset)+";"+lineSteps(endOffset-holdOffset), 12.4, off(endOffset), period, "opacity:1;"+off(endOffset)))
	anim("pane", "pane", "ease-in-out")

	// The eyes read: a sweep per row group while the view moves, a look at the KEV row while it holds.
	look := func(x float64) string { return fmt.Sprintf("transform:translateX(%.0fpx)", x) }
	kevLook := 22 * (kevX - width/2) / (width / 2)
	pupil := []any{0.0, look(-20), 1.2, look(20), 1.8, look(-20)}
	for s := 3.0; s+1.0 <= 6.9; s += 1.1 {
		pupil = append(pupil, s+0.5, look(20), s+1.0, look(-20))
	}
	pupil = append(pupil, 7.0, look(kevLook), 10.2, look(kevLook))
	for s := 10.2; s < 12.3; s += 1.1 {
		pupil = append(pupil, s+0.55, look(20), s+1.1, look(-20))
	}
	pupil = append(pupil, 13.0, look(0), period, look(-20))
	css.WriteString(keyframes("read", pupil...))
	anim("pupil", "read", "ease-in-out")

	sniff := func(s float64) string { return fmt.Sprintf("transform:scale(%.2f)", s) }
	fmt.Fprintf(&css, ".sniff{transform-origin:%s}", hd.origin(nose[0], nose[1]))
	css.WriteString(keyframes("sniff", 0.0, sniff(1), 7.9, sniff(1), 8.1, sniff(1.09), 8.3, sniff(1), 8.5, sniff(1.09), 8.7, sniff(1), period, sniff(1)))
	anim("sniff", "sniff", "ease-in-out")

	rot := func(d float64) string { return fmt.Sprintf("transform:rotate(%.0fdeg)", d) }
	fmt.Fprintf(&css, ".ear-l{transform-origin:%s}.ear-r{transform-origin:%s}", hd.origin(pivotLeft[0], pivotLeft[1]), hd.origin(pivotRight[0], pivotRight[1]))
	css.WriteString(keyframes("ear-l", 0.0, rot(0), 8.7, rot(0), 9.0, rot(9), 10.4, rot(9), 10.9, rot(0), period, rot(0)))
	css.WriteString(keyframes("ear-r", 0.0, rot(0), 8.7, rot(0), 9.0, rot(-9), 10.4, rot(-9), 10.9, rot(0), period, rot(0)))
	anim("ear-l", "ear-l", "ease-out")
	anim("ear-r", "ear-r", "ease-out")

	down := func(y float64) string { return fmt.Sprintf("transform:translateY(%.0fpx)", y) }
	css.WriteString(keyframes("brow", 0.0, down(0), 6.9, down(0), 7.2, down(9), 10.4, down(9), 10.8, down(0), period, down(0)))
	anim("brow", "brow", "ease-in-out")

	lid := func(s float64) string { return fmt.Sprintf("transform:scaleY(%.2f)", s) }
	css.WriteString(".lid{transform-origin:50% 0%;transform:scaleY(0);fill:" + iconColor + "}")
	css.WriteString(keyframes("blink", 0.0, lid(0), 13.4, lid(0), 13.8, lid(0.8), 14.2, lid(0.8), 14.7, lid(0), period, lid(0)))
	anim("lid", "blink", "ease-in-out")

	// The scent: three strands that draw themselves from the KEV row up into the nose, then fade.
	var scent strings.Builder
	for i, dx := range []float64{-16, 0, 16} {
		clear := houndX + tile + 70 // right of the window's title and of the tile
		d := fmt.Sprintf("M%.1f %.1f C%.1f %.1f %.1f %.1f %.1f %.1f S%.1f %.1f %.1f %.1f",
			kevX+dx, kevY, kevX+dx+90, kevY-20, clear+dx*2, kevY-60, clear+dx*2, (kevY+noseY)/2+20,
			noseX+90+dx*2, noseY+24, noseX+dx*0.3, noseY+4)
		// Over the tile each strand rides on a halo of the tile's colour, so it stays one line where it crosses the rose hound.
		fmt.Fprintf(&scent, `<path class="scent halo s%d" clip-path="url(#tile)" pathLength="100" d="%s"/><path class="scent s%d" pathLength="100" d="%s"/>`, i, d, i, d)
		begin := 7.0 + 0.2*float64(i)
		css.WriteString(keyframes(fmt.Sprintf("scent%d", i), 0.0, "stroke-dashoffset:100;opacity:0", begin, "stroke-dashoffset:100;opacity:0",
			begin+0.05, "stroke-dashoffset:100;opacity:.8", begin+1.0, "stroke-dashoffset:0;opacity:.8", begin+1.6, "stroke-dashoffset:0;opacity:0", period, "stroke-dashoffset:0;opacity:0"))
		anim(fmt.Sprintf("s%d", i), fmt.Sprintf("scent%d", i), "ease-in")
	}
	fmt.Fprintf(&css, ".scent{fill:none;stroke:%s;stroke-width:2.2;stroke-linecap:round;stroke-dasharray:100 100}", scentColor)
	fmt.Fprintf(&css, ".scent.halo{stroke:%s;stroke-width:5.5}", tileColor)
	fmt.Fprintf(&scent, `<defs><clipPath id="tile"><rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" rx="%.1f"/></clipPath></defs>`, houndX, houndY, tile, tile, 200*scale)

	// The bay: sound waves that ring out on both sides of the head, at the mouth's height.
	var bay strings.Builder
	for i, r := range []float64{12, 24, 36} {
		for _, side := range []float64{-1, 1} {
			cx := houndX + tile/2 + side*(tile/2+4)
			a := 0.75 // half the wave's angle, in radians
			x1, y1 := cx+side*r*math.Cos(a), mouthY-r*math.Sin(a)
			x2, y2 := cx+side*r*math.Cos(a), mouthY+r*math.Sin(a)
			sweep := 1
			if side < 0 {
				sweep = 0
			}
			fmt.Fprintf(&bay, `<path class="bay a%d" d="M%.1f %.1f A%.0f %.0f 0 0 %d %.1f %.1f"/>`, i, x1, y1, r, r, sweep, x2, y2)
		}
		begin := 9.2 + 0.18*float64(i)
		css.WriteString(keyframes(fmt.Sprintf("bay%d", i), 0.0, "opacity:0", begin, "opacity:0", begin+0.12, "opacity:1", begin+0.9, "opacity:1", begin+1.3, "opacity:0", period, "opacity:0"))
		anim(fmt.Sprintf("a%d", i), fmt.Sprintf("bay%d", i), "ease-out")
	}
	fmt.Fprintf(&css, ".bay{fill:none;stroke:%s;stroke-width:3.2;stroke-linecap:round}", scentColor)
	fmt.Fprintf(&css, "@media(prefers-color-scheme:light){.scent,.bay{stroke:%s}}", iconColor)

	// With reduced motion the banner holds on the pane at the KEV row and nothing moves.
	fmt.Fprintf(&css, "@media(prefers-reduced-motion:reduce){*{animation:none!important}.start,.scent,.bay{opacity:0}.pane{opacity:1;%s}}", off(holdOffset))
	if at >= 0 {
		fmt.Fprintf(&css, "*{animation-delay:-%.2fs!important;animation-play-state:paused!important}", at)
	}

	var svg strings.Builder
	fmt.Fprintf(&svg, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-labelledby="title desc">`, width, height, width, height)
	svg.WriteString(`<title id="title">claude-bloodhounds: the hound reads the scan</title>`)
	svg.WriteString(`<desc id="desc">Claude Code starts with the bloodhounds note and band, then opens the bloodhounds pane on a made-up Mac. The hound reads each row, smells the formula whose advisory is in the CISA KEV catalog, sniffs, perks its ears, bays, and blinks. The Mac, its apps, formulae and CVE ids are invented.</desc>`)
	svg.WriteString("<style>" + css.String() + "</style>")
	fmt.Fprintf(&svg, `<defs><clipPath id="view"><rect x="0" y="%.0f" width="%.0f" height="%.0f"/></clipPath></defs>`, textTop, width, visible*lineHeight)
	fmt.Fprintf(&svg, `<rect class="bg" width="%.0f" height="%.0f" rx="12"/>`, width, height)
	// The terminal's window: a frame, a title bar with its three lights, and the window's title.
	fmt.Fprintf(&svg, `<rect class="frame" x="8.5" y="%.1f" width="%.0f" height="%.0f" rx="10"/>`, termTop+0.5, width-17, height-termTop-9)
	fmt.Fprintf(&svg, `<path class="frame" d="M9 %.1fH%.0f"/>`, termTop+titleBar+0.5, width-9)
	for i, c := range []string{"#ff5f57", "#febc2e", "#28c840"} {
		fmt.Fprintf(&svg, `<circle cx="%.0f" cy="%.0f" r="6" fill="%s"/>`, 30+20*float64(i), termTop+titleBar/2, c)
	}
	fmt.Fprintf(&svg, `<text class="title" x="%.0f" y="%.0f" text-anchor="middle">claude — a made-up Mac</text>`, width/2, termTop+titleBar/2+4.5)
	fmt.Fprintf(&svg, `<g clip-path="url(#view)"><g class="start">%s</g><g class="pane">%s</g></g>`, start, pane)
	svg.WriteString(houndSVG(hd, houndX, houndY, scale))
	svg.WriteString(scent.String())
	svg.WriteString(bay.String())
	svg.WriteString("</svg>\n")
	return os.WriteFile(out, []byte(svg.String()), 0o644)
}
