// ABOUTME: Builds assets/banner.svg: a dark band with the hound and the name over a terminal where /bloodhounds opens the
// ABOUTME: pane. A shared SVG timeline keeps the hound’s downcast gaze and growl in step with the terminal and the KEV highlight.
// ABOUTME: Run from the checkout root: go run ./assets/capture/banner [-at SECONDS -out FILE] (-at freezes one moment, for review).

package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
)

// bandColor is the dark of assets/icon.png, behind the hound.
const bandColor = "#1f1e1d"

const (
	period  = 16.0 // seconds in one loop
	visible = 20   // terminal rows in view
	pad     = 24.0
	band    = 140.0 // height of the dark top band
	icon    = 104.0 // the hound's size in the band
)

const (
	paneScrollStart = 4.0
	paneScrollStop  = 6.8
	kevHighlighted  = 7.4
	kevHoldEnd      = 9.8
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

// appendSteps places each keyframe at the end of an equal time slice so
// typing and scrolling advance one cell or row at a time.
func appendSteps(frames []keyframe, start, end, from, to float64, count int) []keyframe {
	if count <= 0 {
		return frames
	}
	step := (to - from) / float64(count)
	for i := 1; i < count; i++ {
		second := start + (end-start)*float64(i)/float64(count)
		frames = append(frames, keyframe{second, from + step*float64(i)})
	}
	return append(frames, keyframe{end, to})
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
	kevRow, _, err := rowOf(paneDark, "IN KEV")
	if err != nil {
		return err
	}

	promptRow, promptCol, err := rowOf(paneDark, "❯ /bloodhounds")
	if err != nil {
		return err
	}
	typed := len([]rune("/bloodhounds"))

	width := 2*pad + 120*cellWidth
	termTop := band + 18
	titleBar := 30.0
	textTop := termTop + titleBar + 12
	height := textTop + visible*lineHeight + 20
	reading := 7 // the view row the KEV row stops on, so the held view starts at the heading of a finding
	holdOffset := max(0, kevRow-reading)
	endOffset := max(0, len(paneDark)-visible)
	iconX, iconY := pad+8, (band-icon)/2

	var pal palette
	start, err := screenSVG(&pal, startDark, startLight, pad, textTop)
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	pane, err := screenSVG(&pal, paneDark, paneLight, pad, textTop)
	if err != nil {
		return fmt.Errorf("pane: %w", err)
	}

	var css strings.Builder
	fmt.Fprintf(&css, "text{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:%dpx;white-space:pre}", fontSize)
	css.WriteString(pal.css())
	css.WriteString(".box{fill:none;stroke-width:1.1}")
	fmt.Fprintf(&css, ".bg{fill:%s}.frame{fill:none;stroke:#3a3836}.title{fill:#8a8580;font-size:12px}"+
		"@media(prefers-color-scheme:light){.bg{fill:%s}.frame{stroke:#d9d0c0}.title{fill:#8a8070}}", defaults["dark"][1], defaults["light"][1])
	fmt.Fprintf(&css, ".band{fill:%s}.name,.line{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif;white-space:normal}"+
		".name{fill:#f2ebe5;font-size:28px;font-weight:600}.line{fill:#a8a097;font-size:15px}", bandColor)
	fmt.Fprintf(&css, ".kev{fill:%s}.hound-still{display:none}", iconColor)
	// The reduced-motion styles override SMIL to hold the pane at the
	// highlighted advisory and show the resting hound.
	fmt.Fprintf(&css, "@media(prefers-reduced-motion:reduce){.start,.typing,.closed{display:none}.pane{opacity:1!important;transform:translateY(%.0fpx)!important}.kev{opacity:.2!important}.hound-reaction{display:none}.hound-still{display:inline}}", -float64(holdOffset)*lineHeight)

	// Cue times in seconds coordinate the note fade, typing, scrolling, and highlight.
	const noteFadeStart, noteFadeEnd = .9504, 1.0
	const typingStart, typingEnd = 1.2, 2.2992
	const closedFadeStart, closedFadeEnd = 2.6496, 2.7008
	const scrollResume, scrollEnd = 10.4, 12.6
	const kevFadeEnd = 10.3008
	startAttrs, startAnim := (scalarAnimation{attribute: "opacity", mode: "linear",
		frames: []keyframe{{0, 1}, {noteFadeStart, 1}, {noteFadeEnd, 0}, {period, 0}}}).svg(at)
	closedAttrs, closedAnim := (scalarAnimation{attribute: "opacity", mode: "linear",
		frames: []keyframe{{0, 1}, {closedFadeStart, 1}, {closedFadeEnd, 0}, {period, 0}}}).svg(at)
	paneAttrs, paneAnim := (scalarAnimation{attribute: "opacity", mode: "linear",
		frames: []keyframe{{0, 0}, {noteFadeStart, 0}, {noteFadeEnd, 1}, {period, 1}}}).svg(at)

	// The cover reveals one cell per step, including the cell with the prompt bar.
	cells := typed + 1
	typingFrames := appendSteps([]keyframe{{0, 1}}, typingStart, typingEnd, 1, 0, cells)
	typingFrames = append(typingFrames, keyframe{period, 0})
	typingAttrs, typingAnim := (scalarAnimation{attribute: "transform", transform: "scale", mode: "discrete",
		frames: typingFrames}).svg(at)

	// Scroll one whole row at a time so no terminal row is cut in half.
	holdY, endY := -float64(holdOffset)*lineHeight, -float64(endOffset)*lineHeight
	scrollFrames := appendSteps([]keyframe{{0, 0}}, paneScrollStart, paneScrollStop, 0, holdY, holdOffset)
	scrollFrames = appendSteps(scrollFrames, scrollResume, scrollEnd, holdY, endY, endOffset-holdOffset)
	scrollFrames = append(scrollFrames, keyframe{period, endY})
	scrollAttrs, scrollAnim := (scalarAnimation{attribute: "transform", transform: "translate", mode: "discrete",
		frames: scrollFrames}).svg(at)

	// The highlight holds on the row with the advisory in KEV.
	kevAttrs, kevAnim := (scalarAnimation{attribute: "opacity", mode: "spline",
		frames: []keyframe{{0, 0}, {7, 0}, {kevHighlighted, .2}, {kevHoldEnd, .2}, {kevFadeEnd, 0}, {period, 0}}}).svg(at)

	// The lids hide the pupils as the head pitches down and reveal them on the way back up.
	gaze := scalarAnimation{attribute: "fill-opacity", mode: "spline",
		frames: []keyframe{{0, 1}, {4.0304, 1}, {4.3504, 0}, {10.3808, 0}, {10.8496, 1}, {period, 1}}}

	// Inside the pane's group, so they scroll with it: the KEV row's highlight under the text, then the covers that
	// hide what is not typed or open yet.
	row := func(r int) float64 { return textTop + float64(r)*lineHeight }
	highlight := fmt.Sprintf(`<rect class="kev" x="%.1f" y="%.1f" width="%.1f" height="%.0f" rx="3"%s>%s</rect>`,
		pad+3*cellWidth-4, row(kevRow)+1, 114*cellWidth+8, lineHeight, kevAttrs, kevAnim)
	coverX := pad + float64(promptCol+2)*cellWidth
	coverWidth := float64(cells)*cellWidth + 0.5
	// Put the rectangle's right edge at the origin so scaling keeps it fixed.
	covers := fmt.Sprintf(`<g transform="translate(%.1f 0)"><rect class="bg typing" x="%.1f" y="%.1f" width="%.1f" height="%.0f"%s>%s</rect></g><rect class="bg closed" x="9.5" y="%.1f" width="%.0f" height="%.0f"%s>%s</rect>`,
		coverX+coverWidth, -coverWidth, row(promptRow), coverWidth, lineHeight, typingAttrs, typingAnim,
		row(promptRow+1), width-19, float64(len(paneDark))*lineHeight, closedAttrs, closedAnim)

	var svg strings.Builder
	fmt.Fprintf(&svg, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-labelledby="title desc">`, width, height, width, height)
	svg.WriteString(`<title id="title">claude-bloodhounds</title>`)
	svg.WriteString(`<desc id="desc">Claude Code starts with the bloodhounds note. The /bloodhounds command opens the pane on a made-up Mac and scrolls to a Homebrew advisory in the CISA KEV catalog. The hound turns its head down toward the scrolling code. Its upper lids cover its pupils as it looks down. The muzzle foreshortens and the ears hang at the sides. Its brows lower and its muzzle lifts in one motion before trembling at the highlighted advisory. The hound raises its head in one smooth motion after the highlight. The Mac, its apps, formulae and CVE ids are invented.</desc>`)
	svg.WriteString("<style>" + css.String() + "</style>")
	fmt.Fprintf(&svg, `<defs><clipPath id="view"><rect x="0" y="%.0f" width="%.0f" height="%.0f"/></clipPath></defs>`, textTop, width, visible*lineHeight)
	fmt.Fprintf(&svg, `<rect class="bg" width="%.0f" height="%.0f" rx="12"/>`, width, height)
	// The top band: the icon's dark in both themes, with the hound, the name and what it does.
	fmt.Fprintf(&svg, `<rect class="band" width="%.0f" height="%.0f" rx="12"/><rect class="band" y="%.0f" width="%.0f" height="12"/>`, width, band, band-12, width)
	svg.WriteString(houndSVG(hd, iconX, iconY, icon/1024, at, gaze))
	textX := iconX + icon + 22
	fmt.Fprintf(&svg, `<text class="name" x="%.0f" y="%.0f">claude-bloodhounds</text>`, textX, band/2-4)
	fmt.Fprintf(&svg, `<text class="line" x="%.0f" y="%.0f">Finds the weak spots in your Mac's security, inside Claude Code.</text>`, textX, band/2+22)
	// The terminal's window: a frame, a title bar with its three lights, and the window's title.
	fmt.Fprintf(&svg, `<rect class="frame" x="8.5" y="%.1f" width="%.0f" height="%.0f" rx="10"/>`, termTop+0.5, width-17, height-termTop-9)
	fmt.Fprintf(&svg, `<path class="frame" d="M9 %.1fH%.0f"/>`, termTop+titleBar+0.5, width-9)
	for i, c := range []string{"#ff5f57", "#febc2e", "#28c840"} {
		fmt.Fprintf(&svg, `<circle cx="%.0f" cy="%.0f" r="6" fill="%s"/>`, 30+20*float64(i), termTop+titleBar/2, c)
	}
	fmt.Fprintf(&svg, `<text class="title" x="%.0f" y="%.0f" text-anchor="middle">claude — example data</text>`, width/2, termTop+titleBar/2+4.5)
	fmt.Fprintf(&svg, `<g clip-path="url(#view)"><g class="start"%s>%s%s</g><g class="pane"%s%s>%s%s%s%s%s</g></g>`,
		startAttrs, startAnim, start, paneAttrs, scrollAttrs, paneAnim, scrollAnim, highlight, pane, covers)
	svg.WriteString("</svg>\n")
	return os.WriteFile(out, []byte(svg.String()), 0o644)
}
