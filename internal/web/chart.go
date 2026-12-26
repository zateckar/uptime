package web

import (
	"fmt"
	"html/template"
	"math"
	"strconv"
	"strings"
	"time"

	"monitor/internal/alert"
	"monitor/internal/check"
	"monitor/internal/engine"
)

const beats = 30

var rangeNames = map[string]string{"24h": "24 hours", "7d": "7 days", "30d": "30 days", "90d": "90 days"}

func esc(s string) string { return template.HTMLEscapeString(s) }

func num(f float64) string { return strconv.FormatFloat(math.Round(f*10)/10, 'f', -1, 64) }

func msText(ms int) string {
	if ms >= 1000 {
		return strconv.FormatFloat(float64(ms)/1000, 'f', 1, 64) + " s"
	}
	return strconv.Itoa(ms) + " ms"
}

// heartbeat draws the newest checks as bars of equal size, newest on the right.
func heartbeat(cs []check.Check, paused bool, tz *time.Location) template.HTML {
	var b strings.Builder
	failed := 0
	for _, c := range cs {
		if !c.OK() {
			failed++
		}
	}
	label := fmt.Sprintf("Last %d checks: %d failed", len(cs), failed)
	if paused {
		label = "Not checked while paused"
	} else if len(cs) == 0 {
		label = "No checks yet"
	}
	fmt.Fprintf(&b, `<svg class="beat" viewBox="0 0 238 14" preserveAspectRatio="none" role="img" aria-label="%s">`, label)
	for i := range beats {
		class, title := "off", "No check"
		if k := i - (beats - len(cs)); k >= 0 {
			c := cs[k]
			at := time.Unix(c.At, 0).In(tz).Format("2 Jan 15:04")
			class, title = "ok", at+" Passed"
			if !c.OK() {
				class, title = "no", at+" Failed: "+check.Reason(c.Code)
			}
		}
		if paused {
			class, title = "off", "Paused, not checked"
		}
		fmt.Fprintf(&b, `<g><rect class="%s" x="%d" width="6" height="14"/><title>%s</title></g>`, class, i*8, esc(title))
	}
	b.WriteString("</svg>")
	return template.HTML(b.String())
}

// Summary describes a range in a few numbers.
type Summary struct {
	Availability string
	Downtime     int64 // seconds
	Outages      int
	HighestP95   int // -1 when no check passed
}

// watched returns the parts of from..to outside gaps. In a gap nobody knows
// whether the site was up.
func watched(bs []engine.Bucket, from, to int64) (out [][2]int64) {
	for _, b := range bs {
		if b.Gap && b.End > from && b.Start < to {
			if b.Start > from {
				out = append(out, [2]int64{from, b.Start})
			}
			from = b.End
		}
	}
	if from <= to {
		out = append(out, [2]int64{from, to})
	}
	return
}

func length(parts [][2]int64) (n int64) {
	for _, p := range parts {
		n += p[1] - p[0]
	}
	return
}

// summarize clips outages to the monitored part of the range.
func summarize(bs []engine.Bucket, outs []engine.Outage, from, to int64) Summary {
	s := Summary{Availability: "–", HighestP95: -1}
	first := int64(-1)
	for _, b := range bs {
		if b.N > 0 && first < 0 {
			first = max(b.Start, from)
		}
		if b.P95 != nil {
			s.HighestP95 = max(s.HighestP95, check.Sum(*b.P95))
		}
	}
	for _, o := range outs {
		end := o.Ended
		if end == 0 {
			end = to
		}
		if end = min(end, to); end >= from {
			s.Outages++
			s.Downtime += length(watched(bs, max(o.Started, from), end))
		}
	}
	total := length(watched(bs, first, to))
	if first < 0 || total <= 0 {
		return s
	}
	switch v := 100 * (1 - float64(s.Downtime)/float64(total)); {
	case s.Downtime == 0:
		s.Availability = "100%"
	default:
		s.Availability = strconv.FormatFloat(min(max(v, 0), 99.999), 'f', 3, 64) + "%"
	}
	return s
}

// hasRedirects reports whether the sixth layer is needed.
func hasRedirects(bs []engine.Bucket) bool {
	for _, b := range bs {
		if b.P95 != nil && b.P95[check.Redirects] > 0 {
			return true
		}
	}
	return false
}

// trendChart draws the 95th percentile over its phases. Outages are red marks
// across the full height, with no response time beneath them.
func trendChart(bs []engine.Bucket, outs []engine.Outage, r engine.Range, now int64, tz *time.Location) template.HTML {
	const W, H, L, R, T, B = 1100.0, 230.0, 50.0, 8.0, 24.0, 22.0
	const h = H - T - B
	start := now - r.Span
	checks, peak := 0, 0
	for _, b := range bs {
		checks += b.N
		if b.P95 != nil {
			peak = max(peak, check.Sum(*b.P95))
		}
	}
	if checks == 0 {
		return template.HTML(`<p class="empty">No checks ran in the last ` + rangeNames[r.Name] + `.</p>`)
	}
	tick := 25.0
	if peak > 0 {
		raw := math.Max(float64(peak)/4, 1)
		e := math.Pow(10, math.Floor(math.Log10(raw)))
		for _, k := range []float64{1, 2, 2.5, 5, 10} {
			if tick = k * e; tick >= raw {
				break
			}
		}
	}
	top := tick * 4
	x := func(t int64) float64 {
		t = min(max(t, start), now)
		return L + float64(t-start)/float64(r.Span)*(W-L-R)
	}
	y := func(v float64) float64 { return T + h - v/top*h }

	sum := summarize(bs, outs, start, now)
	label := fmt.Sprintf("95th percentile response time over %s. %d outages, availability %s.", rangeNames[r.Name], sum.Outages, sum.Availability)
	if sum.HighestP95 >= 0 {
		label = strings.Replace(label, ".", ", highest "+msText(sum.HighestP95)+".", 1)
	}
	var s strings.Builder
	fmt.Fprintf(&s, `<svg class="trend" viewBox="0 0 %g %g" role="img" aria-label="%s">`, W, H, esc(label))

	for p := range check.Phases {
		var d strings.Builder
		for _, b := range bs {
			if b.P95 == nil || b.P95[p] == 0 {
				continue
			}
			lo := 0.0
			for _, v := range b.P95[:p] {
				lo += float64(v)
			}
			fmt.Fprintf(&d, "M%s %sV%sH%sV%sZ", num(x(b.Start)), num(y(lo)), num(y(lo+float64(b.P95[p]))), num(x(b.End)), num(y(lo)))
		}
		if d.Len() > 0 {
			fmt.Fprintf(&s, `<path class="ph f%d" d="%s"/>`, p, d.String())
		}
	}

	for i := range 5 {
		v, class, text := float64(i)*tick, "gl", "0"
		if i == 0 {
			class = "ax"
		} else if top >= 4000 {
			text = num(v/1000) + " s"
		} else {
			text = num(v) + " ms"
		}
		fmt.Fprintf(&s, `<line class="%s" x1="%g" x2="%g" y1="%[4]s" y2="%[4]s"/><text x="%g" y="%s" text-anchor="end">%s</text>`,
			class, L, W-R, num(y(v)), L-6, num(y(v)+4), text)
	}
	for _, t := range axisTimes(r, start, now, tz) {
		if px := x(t.Unix()); px > L+14 && px < W-24 {
			layout := "2 Jan"
			if r.Tier == 0 {
				layout = "15:04"
			}
			fmt.Fprintf(&s, `<text x="%s" y="%g" text-anchor="middle">%s</text>`, num(px), H-6, t.Format(layout))
		}
	}

	pen := false
	s.WriteString(`<path class="p95" d="`)
	for _, b := range bs {
		if b.P95 == nil {
			pen = false
			continue
		}
		py := num(y(float64(check.Sum(*b.P95))))
		if pen {
			s.WriteString("V" + py)
		} else {
			fmt.Fprintf(&s, "M%s %s", num(x(b.Start)), py)
		}
		s.WriteString("H" + num(x(b.End)))
		pen = true
	}
	s.WriteString(`"/>`)

	layout := map[int]string{0: "15:04", 1: "2 Jan 15:04", 2: "2 Jan 15:04", 3: "2 Jan"}[r.Tier]
	tip := func(text string) string {
		return fmt.Sprintf(`<text class="tip" x="%g" y="15" text-anchor="end">%s</text>`, W-R, esc(text))
	}
	for _, b := range bs {
		w := x(b.End) - x(b.Start)
		if w <= 0 {
			continue
		}
		at := time.Unix(b.Start, 0).In(tz)
		if r.Tier == 3 {
			at = at.UTC() // these periods are days in UTC
		}
		text := at.Format(layout) + ": "
		switch {
		case b.N == 0:
			text += "no checks"
		case b.P95 == nil:
			text += "no successful checks"
		default:
			var parts []string
			for p, v := range b.P95 {
				if p != check.Redirects || v > 0 {
					parts = append(parts, fmt.Sprintf("%s %d", check.PhaseNames[p], v))
				}
			}
			text += fmt.Sprintf("95th percentile %s (%s)", msText(check.Sum(*b.P95)), strings.Join(parts, ", "))
		}
		fmt.Fprintf(&s, `<g><rect class="hit" x="%s" y="%g" width="%s" height="%g"/>%s</g>`, num(x(b.Start)), T, num(w), h, tip(text))
	}
	for _, o := range outs {
		end, open := o.Ended, ""
		if end == 0 {
			end, open = now, " so far"
		}
		if end < start {
			continue
		}
		text := fmt.Sprintf("Outage %s, %s%s: %s", time.Unix(o.Started, 0).In(tz).Format("2 Jan 15:04"), alert.Span(end-o.Started), open, check.Reason(o.Code))
		for _, part := range watched(bs, max(o.Started, start), end) {
			w := math.Max(x(part[1])-x(part[0]), 3)
			px := math.Min(x(part[0]), W-R-w)
			fmt.Fprintf(&s, `<g><rect class="halo" x="%s" y="%g" width="%s" height="%g"/><rect class="out" x="%[5]s" y="%[2]g" width="%[6]s" height="%[4]g"/><rect class="near" x="%[7]s" y="%[2]g" width="%[8]s" height="%[4]g"/>%[9]s</g>`,
				num(px-1.5), T, num(w+3), h, num(px), num(w), num(px-4), num(w+8), tip(text))
		}
	}
	s.WriteString("</svg>")
	return template.HTML(s.String())
}

// axisTimes returns round local times for the labels below the graph.
func axisTimes(r engine.Range, start, now int64, tz *time.Location) (out []time.Time) {
	t := time.Unix(start, 0).In(tz)
	step := func(t time.Time) time.Time { return t.Add(4 * time.Hour) }
	if r.Tier == 0 {
		t = time.Date(t.Year(), t.Month(), t.Day(), t.Hour()/4*4, 0, 0, 0, tz)
	} else {
		days := map[int]int{1: 1, 2: 5, 3: 15}[r.Tier]
		t = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, tz)
		step = func(t time.Time) time.Time { return t.AddDate(0, 0, days) }
	}
	for ; t.Unix() < now; t = step(t) {
		if t.Unix() >= start {
			out = append(out, t)
		}
	}
	return
}
