// ABOUTME: Reads a tmux capture with colour codes into rows of cells: each character with its colours and weight.
// ABOUTME: Knows the SGR codes Claude Code prints (24-bit colours, bold, dim, italic) and drops OSC 8 links.

package main

import (
	"fmt"
	"strconv"
	"strings"
)

// style is how one cell is drawn. An empty colour is the terminal's default.
type style struct {
	FG, BG            string
	Bold, Dim, Italic bool
}

type cell struct {
	Char  rune
	Style style
}

// parseScreen turns captured text into rows. A code it does not know is an error, so a capture never renders wrong
// in silence. tmux writes a code only where the style changes, so a style runs on from one row into the next.
func parseScreen(text string) ([][]cell, error) {
	var rows [][]cell
	var cur style
	for n, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		row, err := parseLine(line, &cur)
		if err != nil {
			return nil, fmt.Errorf("row %d: %w", n+1, err)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func parseLine(line string, cur *style) ([]cell, error) {
	var row []cell
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r != 0x1b {
			row = append(row, cell{r, *cur})
			continue
		}
		if i+1 >= len(runes) {
			return nil, fmt.Errorf("an escape at the end of the line")
		}
		switch runes[i+1] {
		case '[':
			end := i + 2
			for end < len(runes) && runes[end] != 'm' {
				end++
			}
			if end == len(runes) {
				return nil, fmt.Errorf("an unterminated colour code")
			}
			if err := applySGR(cur, string(runes[i+2:end])); err != nil {
				return nil, err
			}
			i = end
		case ']':
			// OSC 8 hyperlink: ESC ] 8 ; params ; uri ESC \. The link's text stays; the link goes.
			end := i + 2
			for end+1 < len(runes) && !(runes[end] == 0x1b && runes[end+1] == '\\') {
				end++
			}
			if end+1 >= len(runes) || !strings.HasPrefix(string(runes[i+2:end]), "8;") {
				return nil, fmt.Errorf("an operating system command that is not a terminated OSC 8 link")
			}
			i = end + 1
		default:
			return nil, fmt.Errorf("an escape sequence ESC %q", runes[i+1])
		}
	}
	return row, nil
}

func applySGR(s *style, params string) error {
	if params == "" {
		*s = style{}
		return nil
	}
	codes := strings.Split(params, ";")
	for i := 0; i < len(codes); i++ {
		code, err := strconv.Atoi(codes[i])
		if err != nil {
			return fmt.Errorf("the colour code %q", params)
		}
		switch {
		case code == 0:
			*s = style{}
		case code == 1:
			s.Bold = true
		case code == 2:
			s.Dim = true
		case code == 3:
			s.Italic = true
		case code == 22:
			s.Bold, s.Dim = false, false
		case code == 23:
			s.Italic = false
		case code == 39:
			s.FG = ""
		case code == 49:
			s.BG = ""
		case (code == 38 || code == 48) && i+4 < len(codes) && codes[i+1] == "2":
			var rgb [3]int
			for k := range 3 {
				v, err := strconv.Atoi(codes[i+2+k])
				if err != nil || v < 0 || v > 255 {
					return fmt.Errorf("the colour code %q", params)
				}
				rgb[k] = v
			}
			hex := fmt.Sprintf("#%02x%02x%02x", rgb[0], rgb[1], rgb[2])
			if code == 38 {
				s.FG = hex
			} else {
				s.BG = hex
			}
			i += 4
		default:
			return fmt.Errorf("the colour code %d in %q", code, params)
		}
	}
	return nil
}
