// ABOUTME: Draws captured rows as SVG text. Dark and light captures of one screen share each run of text; a colour
// ABOUTME: class per pair of colours lets the reader's theme pick between them. Writes SMIL tracks and samples frozen frames.

package main

import (
	"fmt"
	"html"
	"math"
	"strconv"
	"strings"
)

const (
	cellWidth  = 7.8
	lineHeight = 22.0
	fontSize   = 13
)

// The terminal's default colours in each theme.
var defaults = map[string][2]string{"dark": {"#eeeeee", "#191919"}, "light": {"#302a24", "#fbf6e9"}}

// palette names each pair of dark and light styles a class, in the order they first appear.
type palette struct {
	classes map[[2]style]string
	order   [][2]style
}

func (p *palette) class(dark, light style) string {
	key := [2]style{dark, light}
	if name, ok := p.classes[key]; ok {
		return name
	}
	if p.classes == nil {
		p.classes = map[[2]style]string{}
	}
	name := fmt.Sprintf("c%d", len(p.order))
	p.classes[key] = name
	p.order = append(p.order, key)
	return name
}

// css gives each class its fill and weight, dark by default and light under prefers-color-scheme: light.
func (p *palette) css() string {
	var dark, light strings.Builder
	for i, pair := range p.order {
		for theme, s := range map[string]style{"dark": pair[0], "light": pair[1]} {
			fg, bg := s.FG, s.BG
			if fg == "" {
				fg = defaults[theme][0]
			}
			rule := fmt.Sprintf(".c%d{fill:%s}.b%d{fill:%s}.k%d{stroke:%s}", i, fg, i, cmpOr(bg, "none"), i, fg)
			if theme == "dark" {
				dark.WriteString(rule)
			} else {
				light.WriteString(rule)
			}
		}
		s := pair[0]
		var extra []string
		if s.Bold {
			extra = append(extra, "font-weight:700")
		}
		if s.Dim {
			extra = append(extra, "opacity:.72")
		}
		if s.Italic {
			extra = append(extra, "font-style:italic")
		}
		if len(extra) > 0 {
			dark.WriteString(fmt.Sprintf(".c%d,.k%d{%s}", i, i, strings.Join(extra, ";")))
		}
	}
	return dark.String() + "@media(prefers-color-scheme:light){" + light.String() + "}"
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// sameText reports the first row where two captures of one screen differ in their characters, or -1.
func sameText(a, b [][]cell) int {
	if len(a) != len(b) {
		return min(len(a), len(b))
	}
	for y := range a {
		if len(a[y]) != len(b[y]) {
			return y
		}
		for x := range a[y] {
			if a[y][x].Char != b[y][x].Char {
				return y
			}
		}
	}
	return -1
}

// screenSVG draws the rows of a screen from its top left at (x0, y0), one row each lineHeight.
func screenSVG(p *palette, dark, light [][]cell, x0, y0 float64) (string, error) {
	if y := sameText(dark, light); y >= 0 {
		return "", fmt.Errorf("the dark and light captures differ at row %d", y+1)
	}
	var out strings.Builder
	for y, row := range dark {
		top := y0 + float64(y)*lineHeight
		for x := 0; x < len(row); {
			end := x + 1
			for end < len(row) && row[end].Style == row[x].Style && light[y][end].Style == light[y][x].Style {
				end++
			}
			class := p.class(row[x].Style, light[y][x].Style)
			left := x0 + float64(x)*cellWidth
			width := float64(end-x) * cellWidth
			if row[x].Style.BG != "" || light[y][x].Style.BG != "" {
				fmt.Fprintf(&out, `<rect class="b%s" x="%.1f" y="%.1f" width="%.1f" height="%.0f"/>`, class[1:], left, top+2, width, lineHeight-2)
			}
			drawCells(&out, row[x:end], class, left, top)
			x = end
		}
	}
	return out.String(), nil
}

// rowOf is the first row whose text holds needle.
func rowOf(rows [][]cell, needle string) (int, int, error) {
	for y, row := range rows {
		text := make([]rune, len(row))
		for x, c := range row {
			text[x] = c.Char
		}
		if col := strings.Index(string(text), needle); col >= 0 {
			return y, len([]rune(string(text)[:col])), nil
		}
	}
	return 0, 0, fmt.Errorf("no row holds %q", needle)
}

// Box-drawing lines are drawn as strokes that span their whole cell, so borders join from row to row; any other
// character outside ASCII sits alone at its own cell, so a font with another width for it moves nothing after it.
var boxPaths = map[rune]func(l, t, w, h float64) string{
	'─': func(l, t, w, h float64) string { return fmt.Sprintf("M%.1f %.1fh%.1f", l, t+h/2, w) },
	'│': func(l, t, w, h float64) string { return fmt.Sprintf("M%.1f %.1fv%.1f", l+w/2, t, h) },
	'╭': func(l, t, w, h float64) string {
		return fmt.Sprintf("M%.1f %.1fV%.1fQ%.1f %.1f %.1f %.1fH%.1f", l+w/2, t+h, t+h/2+w/2, l+w/2, t+h/2, l+w, t+h/2, l+w)
	},
	'╮': func(l, t, w, h float64) string {
		return fmt.Sprintf("M%.1f %.1fH%.1fQ%.1f %.1f %.1f %.1fV%.1f", l, t+h/2, l, l+w/2, t+h/2, l+w/2, t+h/2+w/2, t+h)
	},
	'╰': func(l, t, w, h float64) string {
		return fmt.Sprintf("M%.1f %.1fV%.1fQ%.1f %.1f %.1f %.1fH%.1f", l+w/2, t, t+h/2-w/2, l+w/2, t+h/2, l+w, t+h/2, l+w)
	},
	'╯': func(l, t, w, h float64) string {
		return fmt.Sprintf("M%.1f %.1fH%.1fQ%.1f %.1f %.1f %.1fV%.1f", l, t+h/2, l, l+w/2, t+h/2, l+w/2, t+h/2-w/2, t)
	},
}

func drawCells(out *strings.Builder, cells []cell, class string, left, top float64) {
	var path strings.Builder
	start := -1
	flush := func(end int) {
		if start < 0 {
			return
		}
		text := make([]rune, 0, end-start)
		for _, c := range cells[start:end] {
			text = append(text, c.Char)
		}
		first := start
		for first < end && cells[first].Char == ' ' {
			first++
		}
		if trimmed := strings.TrimRight(string(text[first-start:]), " "); trimmed != "" {
			n := len([]rune(trimmed))
			fmt.Fprintf(out, `<text class="%s" x="%.1f" y="%.1f"`, class, left+float64(first)*cellWidth, top+15.5)
			if n > 1 {
				fmt.Fprintf(out, ` textLength="%.1f" lengthAdjust="spacingAndGlyphs"`, float64(n)*cellWidth)
			}
			fmt.Fprintf(out, ">%s</text>", html.EscapeString(trimmed))
		}
		start = -1
	}
	for i, c := range cells {
		x := left + float64(i)*cellWidth
		if draw, ok := boxPaths[c.Char]; ok {
			flush(i)
			path.WriteString(draw(x, top, cellWidth, lineHeight))
			continue
		}
		if c.Char > 0x7f {
			flush(i)
			fmt.Fprintf(out, `<text class="%s" x="%.1f" y="%.1f">%s</text>`, class, x, top+15.5, html.EscapeString(string(c.Char)))
			continue
		}
		if start < 0 {
			start = i
		}
	}
	flush(len(cells))
	if path.Len() > 0 {
		fmt.Fprintf(out, `<path class="k%s box" d="%s"/>`, class[1:], path.String())
	}
}

const cssEaseInOut = ".42 0 .58 1"

type keyframe struct {
	second, value float64
}

type scalarAnimation struct {
	attribute string
	transform string
	mode      string
	frames    []keyframe
}

func (a scalarAnimation) svg(at float64) (attributes, animation string) {
	value := a.frames[0].value
	if at >= 0 {
		value = a.valueAt(math.Mod(at, period))
	}
	attributeValue := a.formatValue(value)
	if a.transform != "" {
		attributeValue = a.transform + "(" + attributeValue + ")"
	}
	attributes = fmt.Sprintf(` %s="%s"`, a.attribute, attributeValue)
	if at >= 0 {
		return attributes, ""
	}

	times := make([]string, 0, len(a.frames))
	values := make([]string, 0, len(a.frames))
	for _, frame := range a.frames {
		times = append(times, strconv.FormatFloat(frame.second/period, 'f', 9, 64))
		values = append(values, a.formatValue(frame.value))
	}
	spline := ""
	if a.mode == "spline" {
		spline = cssEaseInOut
	}
	return attributes, animationSVG(a.attribute, a.transform, a.mode, spline, times, values)
}

func (a scalarAnimation) formatValue(value float64) string {
	number := strconv.FormatFloat(value, 'f', -1, 64)
	switch a.transform {
	case "translate":
		return "0 " + number
	case "scale":
		return number + " 1"
	default:
		return number
	}
}

func (a scalarAnimation) valueAt(second float64) float64 {
	for i, next := range a.frames[1:] {
		if second < next.second {
			prev := a.frames[i]
			if a.mode == "discrete" || prev.value == next.value {
				return prev.value
			}
			progress := (second - prev.second) / (next.second - prev.second)
			if a.mode == "spline" {
				progress = easeInOut(progress)
			}
			return prev.value + progress*(next.value-prev.value)
		}
	}
	return a.frames[len(a.frames)-1].value
}

func easeInOut(progress float64) float64 {
	// Invert the x component of cubic-bezier(.42, 0, .58, 1), then evaluate y.
	lo, hi := 0.0, 1.0
	for range 24 {
		t := (lo + hi) / 2
		u := 1 - t
		x := 3*u*t*(.42*u+.58*t) + t*t*t
		if x < progress {
			lo = t
		} else {
			hi = t
		}
	}
	return smooth((lo + hi) / 2)
}

func animationSVG(attribute, transform, mode, spline string, times, values []string) string {
	elem := "animate"
	extra := ""
	if transform != "" {
		elem = "animateTransform"
		extra = fmt.Sprintf(` type="%s"`, transform)
	}
	if spline != "" {
		extra += fmt.Sprintf(` keySplines="%s"`, strings.Repeat(spline+";", len(times)-2)+spline)
	}
	return fmt.Sprintf(`<%s attributeName="%s" dur="%gs" repeatCount="indefinite" calcMode="%s" keyTimes="%s"%s values="%s"/>`,
		elem, attribute, period, mode, strings.Join(times, ";"), extra, strings.Join(values, ";"))
}
