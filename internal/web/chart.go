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

var rangeNames = map[string]string{"1h": "1 hour", "6h": "6 hours", "24h": "24 hours", "7d": "7 days", "30d": "30 days", "90d": "90 days"}

func intervalLabel(step int64) string {
	if step < 3600 {
		return plural(step/60, "minute", "minutes")
	}
	return plural(step/3600, "hour", "hours")
}

func periodLabel(b engine.Bucket, now int64, tz *time.Location) string {
	a, z := time.Unix(b.Start, 0).In(tz), time.Unix(min(b.End, now), 0).In(tz)
	const layout = "2 Jan 15:04:05"
	left, right := a.Format(layout), z.Format(layout)
	if a.YearDay() == z.YearDay() {
		right = z.Format("15:04:05")
	}
	_, x := a.Zone()
	if _, y := z.Zone(); x != y {
		left += " " + a.Format("MST")
	}
	return left + "–" + right + " " + z.Format("MST")
}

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
	b.Grow(128 + beats*96)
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
		if paused {
			title = "Paused, not checked"
		} else if k := i - (beats - len(cs)); k >= 0 {
			c := cs[k]
			at := time.Unix(c.At, 0).In(tz).Format("2 Jan 15:04")
			class, title = "ok", at+" Passed"
			if !c.OK() {
				class, title = "no", at+" Failed: "+check.Reason(c.Code)
			}
		}
		b.WriteString(`<g><rect class="` + class + `" x="`)
		b.WriteString(strconv.Itoa(i * 8))
		b.WriteString(`" width="6" height="14"/><title>`)
		b.WriteString(esc(title))
		b.WriteString("</title></g>")
	}
	b.WriteString("</svg>")
	return template.HTML(b.String())
}

// Summary describes a range in a few numbers.
type Summary struct {
	Availability   string
	watchedSeconds int64
	Downtime       int64 // seconds
	Outages        int
	HighestP95     int // -1 when no check passed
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
	if first >= 0 {
		from = first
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
	s.watchedSeconds = total
	switch v := 100 * (1 - float64(s.Downtime)/float64(total)); {
	case s.Downtime == 0:
		s.Availability = "100%"
	default:
		s.Availability = strconv.FormatFloat(min(max(v, 0), 99.999), 'f', 3, 64) + "%"
	}
	return s
}

// Round from the measured durations and reserve 100% for zero downtime.
func (s Summary) badge() string {
	if s.watchedSeconds == 0 || s.Downtime == 0 {
		return s.Availability
	}
	hundredths := ((s.watchedSeconds-s.Downtime)*10000 + s.watchedSeconds/2) / s.watchedSeconds
	return strconv.FormatFloat(float64(min(max(hundredths, 0), 9999))/100, 'f', -1, 64) + "%"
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
	checks, peak, populated := 0, 0, 0
	for _, b := range bs {
		checks += b.N
		if b.P95 != nil {
			populated++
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
	s.Grow(1400 + populated*520)
	// Scale only the data. Axis labels and readouts stay at the UI font size
	// even on a narrow phone. Percentages use the same plot as the paths.
	plot := fmt.Sprintf(`<svg class="plot" aria-hidden="true" viewBox="%g 0 %g %g" preserveAspectRatio="none">`, L, W-L-R, H)
	xpct := func(px float64) string { return strconv.FormatFloat(100*(px-L)/(W-L-R), 'f', 3, 64) + "%" }
	ypct := func(py float64) string { return strconv.FormatFloat(100*py/H, 'f', 3, 64) + "%" }
	fmt.Fprintf(&s, `<svg class="trend" role="img" aria-label="%s">%s`, esc(label), plot)

	// A bucket shares both x coordinates across every layer. The top of
	// each phase is also the bottom of the next one.
	var paths [check.Phases]strings.Builder
	for _, b := range bs {
		if b.P95 == nil {
			continue
		}
		left, right := num(x(b.Start)), num(x(b.End))
		total, bottom := 0, num(y(0))
		for p, ms := range b.P95 {
			if ms == 0 {
				continue
			}
			total += int(ms)
			upper := num(y(float64(total)))
			paths[p].WriteString("M" + left + " " + bottom + "V" + upper + "H" + right + "V" + bottom + "Z")
			bottom = upper
		}
	}
	for p := range paths {
		if paths[p].Len() > 0 {
			fmt.Fprintf(&s, `<path class="ph f%d" d="%s"/>`, p, paths[p].String())
		}
	}

	var axes strings.Builder
	for i := range 5 {
		v, class, text := float64(i)*tick, "gl", "0"
		if i == 0 {
			class = "ax"
		} else if top >= 4000 {
			text = num(v/1000) + " s"
		} else {
			text = num(v) + " ms"
		}
		fmt.Fprintf(&s, `<line class="%s" x1="%g" x2="%g" y1="%[4]s" y2="%[4]s"/>`, class, L, W-R, num(y(v)))
		fmt.Fprintf(&axes, `<text x="-6" y="%s" dy="4" text-anchor="end">%s</text>`, ypct(y(v)), text)
	}
	for i, t := range axisTimes(r, start, now, tz) {
		if px := x(t.Unix()); px > L+14 && px < W-26 {
			layout := "2 Jan"
			if r.Raw() {
				layout = "15:04"
			}
			class := "tick"
			if i%2 != 0 {
				class += " minor"
			}
			if px > W-90 {
				class += " edge"
			}
			fmt.Fprintf(&axes, `<text class="%s" x="%s" y="100%%" dy="-5" text-anchor="middle">%s</text>`, class, xpct(px), t.Format(layout))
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
	s.WriteString(`"/></svg>`)
	s.WriteString(axes.String())

	// When the first observation spans less than a pixel, mark its value
	// with a point. Never widen the filled time interval to make it visible.
	for _, b := range bs {
		if b.P95 != nil && x(b.End)-x(b.Start) < 1 {
			fmt.Fprintf(&s, `<circle class="sample" cx="%s" cy="%s" r="2.5"/>`, xpct(x(b.Start)), ypct(y(float64(check.Sum(*b.P95)))))
		}
	}
	tip := func(text string) string {
		return `<foreignObject class="tip" x="-44" y="0" width="100%" height="80"><div xmlns="http://www.w3.org/1999/xhtml">` + esc(text) + `</div></foreignObject>`
	}
	seen := false
	for _, b := range bs {
		if !seen && b.N == 0 {
			continue
		}
		w := x(b.End) - x(b.Start)
		if w <= 0 && b.N == 0 {
			continue
		}
		text := periodLabel(b, now, tz) + " · "
		switch {
		case b.N == 0:
			text += "no checks"
		case b.P95 == nil:
			text += plural(int64(b.N), "check", "checks") + " · no successful checks"
		default:
			var parts []string
			for p, v := range b.P95 {
				if p == check.Download && v == 0 {
					parts = append(parts, "Download <1 ms")
				} else if p != check.Redirects || v > 0 {
					parts = append(parts, fmt.Sprintf("%s %d", check.PhaseNames[p], v))
				}
			}
			text += fmt.Sprintf("%s · 95th percentile %s (%s)", plural(int64(b.N), "check", "checks"), msText(check.Sum(*b.P95)), strings.Join(parts, ", "))
		}
		px := x(b.Start)
		// Expand into unused space before the first check. On small screens
		// even a full period can be only two pixels wide.
		if !seen {
			px = max(L, min(px, x(b.End)-18))
			w = x(b.End) - px
			seen = true
		} else if b.N > 0 && w < 4 {
			px = max(L, x(b.End)-4)
			w = x(b.End) - px
		}
		fmt.Fprintf(&s, `<g><rect class="hit" x="%s" y="%s" width="%s" height="%s"/>%s</g>`, xpct(px), ypct(T), xpct(L+w), ypct(h), tip(text))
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
			s.WriteString("<g>" + plot)
			fmt.Fprintf(&s, `<rect class="halo" x="%s" y="%g" width="%s" height="%g"/><rect class="out" x="%[5]s" y="%[2]g" width="%[6]s" height="%[4]g"/><rect class="near" x="%[7]s" y="%[2]g" width="%[8]s" height="%[4]g"/></svg>%[9]s</g>`,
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
	if r.Raw() {
		interval := time.Duration(r.Span/6) * time.Second
		t = time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, tz)
		step = func(t time.Time) time.Time { return t.Add(interval) }
	} else {
		days := map[string]int{"7d": 1, "30d": 5, "90d": 15}[r.Name]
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
