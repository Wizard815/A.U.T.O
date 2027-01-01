package hub

// The home screen for a terminal (GET /screen.txt): the same data and the
// same sign-in as /screen, as plain text for `watch curl`.

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// plain keeps text from a log or another app on one line with no control
// characters, so it can't move the cursor or recolour Wizard's terminal.
func plain(s string, max int) string {
	s = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s)), " ")
	if r := []rune(s); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}

func writeScreenText(w io.Writer, d *ScreenData, now time.Time) {
	pct := func(label string, v *float64) string {
		if v == nil {
			return ""
		}
		return fmt.Sprintf("  %s %3.0f%%", label, *v)
	}
	fmt.Fprintf(w, "%s  %s\n\n", now.Format("3:04 PM"), plain(d.Headline, 200))
	states := map[string]string{"nodata": "no data", "gone": "unplugged"}
	for _, n := range d.Nodes {
		state := n.State
		if s := states[state]; s != "" {
			state = s
		}
		fmt.Fprintf(w, "%-14s %-8s%s%s%s", plain(n.Name, 14), state, pct("cpu", n.CPU), pct("ram", n.Mem), pct("disk", n.Disk))
		if n.Temp != nil {
			fmt.Fprintf(w, "  %3.0f°C", *n.Temp)
		}
		fmt.Fprintln(w)
		for _, g := range n.GPUs {
			fmt.Fprintf(w, "  %-22s%s", plain(g.Name, 22), pct("busy", g.Util))
			if g.MemUsed != nil && g.MemTotal != nil && *g.MemTotal > 0 {
				fmt.Fprintf(w, "  vram %.0f/%.0f G", *g.MemUsed/1024, *g.MemTotal/1024)
			}
			if g.Temp != nil {
				fmt.Fprintf(w, "  %.0f°C", *g.Temp)
			}
			if g.Power != nil {
				fmt.Fprintf(w, "  %.0f W", *g.Power)
			}
			fmt.Fprintln(w)
		}
	}
	list := func(title, empty string, items []ScreenItem, max int) {
		fmt.Fprintf(w, "\n%s\n", title)
		if len(items) == 0 {
			fmt.Fprintf(w, "  %s\n", empty)
		}
		for i, x := range items {
			if i == max {
				fmt.Fprintf(w, "  +%d more\n", len(items)-max)
				break
			}
			line := x.Text
			if x.Where != "" {
				line = x.Where + ": " + line
			}
			if x.Detail != "" {
				line += " (" + x.Detail + ")"
			}
			fmt.Fprintf(w, "  %s\n", plain(line, 100))
		}
	}
	list("DOING NOW", "Nothing running.", d.Doing, 8)
	list("NEEDS YOU", "Nothing needs you.", d.Needs, 6)
	list("RECENTLY", "No events yet.", d.Recent, 5)
	for _, s := range d.Sources {
		if !s.OK {
			fmt.Fprintf(w, "\n%s: %s", s.Name, plain(s.Error, 60))
		}
	}
}

func (h *Hub) screenText(w http.ResponseWriter, r *http.Request) {
	d, err := h.screenData(r.Context())
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	writeScreenText(w, d, time.Now())
}
