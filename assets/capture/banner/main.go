// ABOUTME: Builds assets/banner.svg: a dark band with the hound and the name over a terminal where /bloodhounds opens the
// ABOUTME: pane. The hound follows the rows with its eyes, then frowns and growls at the KEV match.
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
	kevFadeEnd      = 10.3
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
	anim := func(class, name, timing string) {
		fmt.Fprintf(&css, ".%s{animation:%s %.0fs %s infinite}", class, name, period, timing)
	}

	// The session starts with the note and the band, then /bloodhounds is typed and the pane opens.
	css.WriteString(".start{opacity:0}")
	css.WriteString(keyframes("start", 0.0, "opacity:1", 0.95, "opacity:1", 1.0, "opacity:0", period, "opacity:0"))
	anim("start", "start", "linear")
	css.WriteString(".typing,.closed{transform-box:fill-box;transform-origin:100% 50%}")
	// The cover spans the command and the cell after it, which the prompt bar fills, so each step reveals one cell.
	css.WriteString(keyframes("typing", 0.0, "transform:scaleX(1)", 1.2, "transform:scaleX(1);animation-timing-function:steps("+fmt.Sprint(typed+1)+",end)", 2.3, "transform:scaleX(0)", period, "transform:scaleX(0)"))
	anim("typing", "typing", "linear")
	css.WriteString(keyframes("closed", 0.0, "opacity:1", 2.65, "opacity:1", 2.7, "opacity:0", period, "opacity:0"))
	anim("closed", "closed", "linear")

	// The view scrolls a whole row at a time, as a terminal does, so no row is ever cut in half.
	lineSteps := func(rows int) string { return fmt.Sprintf("animation-timing-function:steps(%d,end)", max(1, rows)) }
	off := func(rows int) string { return fmt.Sprintf("transform:translateY(%.0fpx)", -float64(rows)*lineHeight) }
	css.WriteString(keyframes("pane", 0.0, "opacity:0;"+off(0), 0.95, "opacity:0;"+off(0), 1.0, "opacity:1;"+off(0),
		paneScrollStart, off(0)+";"+lineSteps(holdOffset), paneScrollStop, off(holdOffset), 10.4, off(holdOffset)+";"+lineSteps(endOffset-holdOffset), 12.6, off(endOffset), period, "opacity:1;"+off(endOffset)))
	anim("pane", "pane", "linear")

	// The highlight holds on the row with the advisory in KEV.
	fmt.Fprintf(&css, ".kev{fill:%s;opacity:0}", iconColor)
	css.WriteString(keyframes("kev", 0.0, "opacity:0", 7.0, "opacity:0", kevHighlighted, "opacity:.2", kevHoldEnd, "opacity:.2", kevFadeEnd, "opacity:0", period, "opacity:0"))
	anim("kev", "kev", "ease-in-out")

	const eyesAtRest = "fill:" + iconColor + ";transform:translate(0,0)"
	gaze := func(x, y int) string {
		return fmt.Sprintf("fill:#e4a397;transform:translate(%dpx,%dpx)", x, y)
	}
	threat := gaze(40, 6)
	css.WriteString(keyframes("hound-gaze", 0.0, eyesAtRest, paneScrollStart, eyesAtRest,
		4.3, gaze(-32, -3), 6.5, gaze(14, 9), paneScrollStop, threat,
		kevFadeEnd, threat, 10.85, eyesAtRest, period, eyesAtRest))
	anim("hound-pupil", "hound-gaze", "ease-in-out")
	css.WriteString(".hound-still{display:none}")

	// Reduced motion uses the resting trace and holds the pane at the highlighted KEV row.
	fmt.Fprintf(&css, "@media(prefers-reduced-motion:reduce){*{animation:none!important}.start,.closed{opacity:0}.typing{transform:scaleX(0)}.kev{opacity:.2}.pane{opacity:1;%s}.hound-reaction{display:none}.hound-still{display:inline}}", off(holdOffset))
	if at >= 0 {
		fmt.Fprintf(&css, "*{animation-delay:-%.2fs!important;animation-play-state:paused!important}", at)
	}

	// Inside the pane's group, so they scroll with it: the KEV row's highlight under the text, then the covers that
	// hide what is not typed or open yet.
	row := func(r int) float64 { return textTop + float64(r)*lineHeight }
	highlight := fmt.Sprintf(`<rect class="kev" x="%.1f" y="%.1f" width="%.1f" height="%.0f" rx="3"/>`, pad+3*cellWidth-4, row(kevRow)+1, 114*cellWidth+8, lineHeight)
	covers := fmt.Sprintf(`<rect class="bg typing" x="%.1f" y="%.1f" width="%.1f" height="%.0f"/><rect class="bg closed" x="9.5" y="%.1f" width="%.0f" height="%.0f"/>`,
		pad+float64(promptCol+2)*cellWidth, row(promptRow), float64(typed+1)*cellWidth+0.5, lineHeight,
		row(promptRow+1), width-19, float64(len(paneDark))*lineHeight)

	var svg strings.Builder
	fmt.Fprintf(&svg, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %.0f %.0f" width="%.0f" height="%.0f" role="img" aria-labelledby="title desc">`, width, height, width, height)
	svg.WriteString(`<title id="title">claude-bloodhounds</title>`)
	svg.WriteString(`<desc id="desc">Claude Code starts with the bloodhounds note. The /bloodhounds command opens the pane on a made-up Mac and scrolls to a Homebrew advisory in the CISA KEV catalog. The hound looks down and across the scrolling rows. Its eyes lock onto the highlighted advisory, its brows lower, and its muzzle lifts and trembles in a growl. The hound relaxes after the highlight fades. The Mac, its apps, formulae and CVE ids are invented.</desc>`)
	svg.WriteString("<style>" + css.String() + "</style>")
	fmt.Fprintf(&svg, `<defs><clipPath id="view"><rect x="0" y="%.0f" width="%.0f" height="%.0f"/></clipPath></defs>`, textTop, width, visible*lineHeight)
	fmt.Fprintf(&svg, `<rect class="bg" width="%.0f" height="%.0f" rx="12"/>`, width, height)
	// The top band: the icon's dark in both themes, with the hound, the name and what it does.
	fmt.Fprintf(&svg, `<rect class="band" width="%.0f" height="%.0f" rx="12"/><rect class="band" y="%.0f" width="%.0f" height="12"/>`, width, band, band-12, width)
	svg.WriteString(houndSVG(hd, iconX, iconY, icon/1024, at))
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
	fmt.Fprintf(&svg, `<g clip-path="url(#view)"><g class="start">%s</g><g class="pane">%s%s%s</g></g>`, start, highlight, pane, covers)
	svg.WriteString("</svg>\n")
	return os.WriteFile(out, []byte(svg.String()), 0o644)
}
