package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"monitor/internal/check"
	"monitor/internal/engine"
	"monitor/internal/monitors"
)

var metricNames = map[string]string{"p50": "Median", "p95": "95th percentile", "max": "Maximum"}

func withQuery(link, key, value string) string {
	u, _ := url.Parse(link)
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// Start, end (zero for a raw check), count, failures, representative time,
// status/error code, then six phase durations. A negative count identifies
// a historical p95-only period that cannot supply a different statistic.
type chartRow [12]int64

func sampleRow(c check.Check) chartRow {
	row := chartRow{c.At, 0, 1, 0, c.At, int64(c.Code)}
	if !c.OK() {
		row[3] = 1
	}
	for i, v := range c.Phases {
		row[6+i] = int64(v)
	}
	return row
}

type chartPacket struct {
	Key, Zone, Label       string
	Now, Span, Step, Every int64
	Rows                   []chartRow
	Out                    [][3]int64
	First, Cut             int64
}

func prepareChart(d *monitorData, bs []engine.Bucket, outs []engine.Outage, now int64, cursor string) int {
	r := d.Range
	start := now - r.Span
	data := chartPacket{Key: sprintf("%d-%d-%s-%s", d.WS, d.M.ID, r.Name, d.Metric), Zone: d.loc.String(), Label: d.MetricLabel, Span: r.Span, Step: r.Step, Every: int64(d.M.Every)}
	peak := -1
	add := func(row chartRow) {
		data.Rows = append(data.Rows, row)
		if row[11] > 0 {
			d.Redirects = true
		}
		if row[5]&int64(check.Failed) != 0 || row[5] == 0 && row[4] == 0 {
			return
		}
		total := 0
		for _, v := range row[6:] {
			total += int(v)
		}
		peak = max(peak, total)
	}
	if r.Raw() {
		data.Step = 0
		for _, b := range bs {
			for _, c := range b.Raw {
				if c.At >= start {
					add(sampleRow(c))
				}
			}
		}
		if d.Static {
			for i, row := range data.Rows {
				end := now
				if i+1 < len(data.Rows) {
					end = data.Rows[i+1][0]
				}
				if end-row[0] > 2*data.Every+120 {
					end = row[0] + data.Every
				}
				b := engine.Bucket{Start: row[0], End: end, N: 1}
				if row[3] == 0 {
					b.P95 = new([check.Phases]uint16)
					for j, v := range row[6:] {
						b.P95[j] = uint16(v)
					}
				} else {
					b.Failed = 1
				}
				d.Buckets = append(d.Buckets, b)
			}
		}
	} else {
		idx := map[string]int{"p50": 0, "p95": 1, "max": 2}[d.Metric]
		for i, b := range bs {
			if b.N == 0 {
				continue
			}
			var row chartRow
			if b.Samples != nil {
				c := b.Samples[idx]
				row = sampleRow(c)
				bs[i].P95 = &b.Samples[idx].Phases
			}
			row[0], row[1], row[2], row[3] = b.Start, b.End, int64(b.N), int64(b.Failed)
			if b.Legacy {
				d.Legacy = true
				row[2] = -row[2]
				if idx == 1 && b.P95 != nil {
					row[4] = -1
					for j, v := range b.P95 {
						row[6+j] = int64(v)
					}
				} else {
					bs[i].P95 = nil
				}
			}
			add(row)
		}
		if d.Static {
			d.Buckets = bs
		}
	}
	for _, o := range outs {
		end := o.Ended
		if end == 0 {
			end = now
		}
		for _, p := range watched(bs, max(start, o.Started), min(end, now)) {
			if o.Ended == 0 && p[1] == now {
				p[1] = 0
			}
			data.Out = append(data.Out, [3]int64{p[0], p[1], int64(o.Code)})
		}
	}
	if d.Static {
		d.Outages, d.Now = outs, now
	}
	// Don't invalidate the plot on a clock tick. The browser keeps its SVG
	// and zoom until observations, outages, range or timezone actually change.
	full, _ := json.Marshal(data)
	hash := sha256.Sum256(full)
	d.ChartVersion = hex.EncodeToString(hash[:8])
	if len(data.Rows) == 0 {
		return peak
	}
	data.Now = now
	data.First = data.Rows[0][0]
	// Replace the last (possibly incomplete) interval and append new rows.
	// Resend the first row as well when the moving left edge changes.
	if key, at, ok := strings.Cut(cursor, ":"); ok && key == data.Key {
		cut, err := strconv.ParseInt(at, 10, 64)
		if err == nil && len(data.Rows) > 1 && cut > data.First && cut <= data.Rows[len(data.Rows)-1][0] && data.Rows[1][0] != data.First {
			for i, row := range data.Rows {
				if row[0] >= cut {
					data.Cut = cut
					data.Rows = append([]chartRow{data.Rows[0]}, data.Rows[i:]...)
					break
				}
			}
		}
	}
	encoded, _ := json.Marshal(data)
	d.Series = string(encoded)
	return peak
}

// Drill down only within the authenticated workspace and retained week.
func (s *Server) chartSamples(w http.ResponseWriter, r *http.Request, ws, id, now int64) error {
	from, e1 := strconv.ParseInt(r.FormValue("from"), 10, 64)
	to, e2 := strconv.ParseInt(r.FormValue("to"), 10, 64)
	if e1 != nil || e2 != nil || from >= to || from > now || to < now-7*86400 {
		http.Error(w, "Invalid sample window", http.StatusBadRequest)
		return nil
	}
	ms, err := s.Repo.List(r.Context(), ws, id)
	if err != nil {
		return err
	}
	if len(ms) != 1 {
		return monitors.ErrNotFound
	}
	cs, err := s.Engine.Trends.Checks(r.Context(), id, max(from, now-7*86400), min(to, now))
	if err != nil {
		return err
	}
	rows := make([]chartRow, 0, len(cs))
	for _, c := range cs {
		rows = append(rows, sampleRow(c))
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	return json.NewEncoder(w).Encode(rows)
}
