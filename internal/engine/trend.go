// Package engine schedules checks, records outages and keeps trends.
package engine

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"monitor/internal/check"
	"monitor/internal/store"
)

// Tier 0 uses raw checks. Step on per-check views is only for availability.
type Range struct {
	Name       string
	Span, Step int64
	Tier       int
}

var Ranges = [...]Range{
	{"24h", 86400, 900, 0},
	{"7d", 7 * 86400, 900, 0},
	{"30d", 30 * 86400, 3600, 4},
	{"90d", 90 * 86400, 10800, 5},
	{"1h", 3600, 900, 0},
	{"6h", 21600, 900, 0},
}

func (r Range) Raw() bool { return r.Span <= 86400 }

var legacyRanges = [...]Range{
	{"7d", 7 * 86400, 7200, 1},
	{"30d", 30 * 86400, 21600, 2},
	{"90d", 90 * 86400, 86400, 3},
}

const (
	keepRecent  = 7 * 86400
	keepOutages = 90 * 86400 // for outages that never became incidents
	settle      = 120        // wait for checks that were running when a period ended
)

// Bucket summarises one period. P95 holds the phases of the passing check at
// the 95th percentile, or nil when no check passed.
type Bucket struct {
	Start, End int64
	N, Failed  int
	P95        *[check.Phases]uint32
	Samples    *[3]check.Check
	Raw        []check.Check // per-check views use the same read as availability
	Legacy     bool
	Gap        bool // nothing was watching: the app was off or the monitor paused
}

// missed is the time without checks after which a monitor counts as not
// watched. It leaves room for a slow check and a quick restart.
func missed(every int) int64 { return 2*int64(every) + 120 }

// MarkGaps marks empty periods in which checks were due but did not run.
// Checks less frequent than the periods leave empty ones too, so only longer
// stretches count.
func MarkGaps(bs []Bucket, every int, now int64) {
	seen := false
	for i := 0; i < len(bs); i++ {
		if bs[i].N > 0 {
			seen = true
			continue
		}
		j := i
		for j < len(bs) && bs[j].N == 0 {
			j++
		}
		if seen && min(bs[j-1].End, now)-bs[i].Start > missed(every) {
			for k := i; k < j; k++ {
				bs[k].Gap = true
			}
		}
		i = j - 1
	}
}

type Trends struct{ DB *store.DB }

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Append adds a check to its hour.
func (t *Trends) Append(ctx context.Context, tx *sql.Tx, monitor int64, c check.Check) error {
	var b []byte
	err := tx.QueryRowContext(ctx, "SELECT checks FROM recent WHERE monitor_id=? AND hour=?", monitor, c.At/3600).Scan(&b)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(b) == 0 {
		if _, err := tx.ExecContext(ctx, "UPDATE monitors SET first_check=? WHERE id=? AND first_check IS NULL", c.At, monitor); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, "INSERT INTO recent VALUES(?1,?2,?3) ON CONFLICT DO UPDATE SET checks=?3", monitor, c.At/3600, c.Append(b))
	return err
}

// newest returns the time of the newest stored check, or 0.
func newest(ctx context.Context, tx *sql.Tx, monitor int64) (int64, error) {
	var h int64
	var b []byte
	err := tx.QueryRowContext(ctx, "SELECT hour,checks FROM recent WHERE monitor_id=? ORDER BY hour DESC LIMIT 1", monitor).Scan(&h, &b)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if cs := check.Tail(h, b, 1); len(cs) > 0 {
		return cs[len(cs)-1].At, err
	}
	return 0, err
}

func recent(ctx context.Context, q queryer, monitor, from, until int64) (out []check.Check, err error) {
	rows, err := q.QueryContext(ctx, "SELECT hour,checks FROM recent WHERE monitor_id=? AND hour>=? AND hour<? ORDER BY hour", monitor, from/3600, until/3600)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h int64
		var b []byte
		if err := rows.Scan(&h, &b); err != nil {
			return nil, err
		}
		out = append(out, check.Decode(h, b)...)
	}
	return out, rows.Err()
}

// LastBatch reads the newest checks per monitor, oldest first. Only sparse
// histories need a second query for blocks older than the previous hour.
func (t *Trends) LastBatch(ctx context.Context, ids []int64, n int, now int64) (map[int64][]check.Check, error) {
	out := make(map[int64][]check.Check, len(ids))
	read := func(ids []int64, op string) error {
		if len(ids) == 0 {
			return nil
		}
		keys, _ := json.Marshal(ids)
		rows, err := t.DB.R.QueryContext(ctx, `SELECT monitor_id,hour,checks FROM recent
            WHERE monitor_id IN (SELECT value FROM json_each(?)) AND hour `+op+` ?
            ORDER BY monitor_id DESC, hour DESC`, string(keys), now/3600-1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, h int64
			var b sql.RawBytes
			if err := rows.Scan(&id, &h, &b); err != nil {
				return err
			}
			if remaining := n - len(out[id]); remaining > 0 {
				out[id] = append(check.Tail(h, b, remaining), out[id]...)
			}
		}
		return rows.Err()
	}
	if err := read(ids, ">="); err != nil {
		return nil, err
	}
	var sparse []int64
	for _, id := range ids {
		if len(out[id]) < n {
			sparse = append(sparse, id)
		}
	}
	return out, read(sparse, "<")
}

func summarise(start, step int64, cs []check.Check) Bucket {
	b := Bucket{Start: start, End: start + step, N: len(cs)}
	for _, c := range cs {
		if !c.OK() {
			b.Failed++
		}
	}
	if samples, ok := check.Representatives(cs); ok {
		b.Samples = &samples
		b.P95 = &samples[1].Phases
	}
	return b
}

func group(cs []check.Check, step int64) map[int64][]check.Check {
	m := map[int64][]check.Check{}
	for _, c := range cs {
		k := c.At - c.At%step
		m[k] = append(m[k], c)
	}
	return m
}

// DayCoverage batches the same 24-hour periods as Buckets, without
// calculating latency percentiles. Count only checks inside the rolling window.
func (t *Trends) DayCoverage(ctx context.Context, ids []int64, now int64) (map[int64][]Bucket, error) {
	out := make(map[int64][]Bucket, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	r := Ranges[0]
	first := (now - r.Span) / r.Step * r.Step
	keys, _ := json.Marshal(ids)
	rows, err := t.DB.R.QueryContext(ctx, `SELECT monitor_id,hour,checks,coalesce(first_check,created)
		FROM recent JOIN monitors ON monitors.id=recent.monitor_id
		WHERE monitor_id IN (SELECT value FROM json_each(?)) AND hour BETWEEN ? AND ?`, string(keys), first/3600, now/3600)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, h, since int64
		var raw sql.RawBytes
		if err := rows.Scan(&id, &h, &raw, &since); err != nil {
			return nil, err
		}
		bs := out[id]
		if bs == nil {
			bs = make([]Bucket, (now-first)/r.Step+1)
			for i := range bs {
				start := first + int64(i)*r.Step
				bs[i] = Bucket{Start: start, End: start + r.Step}
			}
			out[id] = bs
		}
		for _, c := range check.Decode(h, raw) {
			if c.At < now-r.Span || c.At > now {
				continue
			}
			b := &bs[(c.At-first)/r.Step]
			b.N++
			if !c.OK() {
				b.Failed++
			}
			if since > b.Start && since < b.End {
				b.Start = since
			}
		}
	}
	return out, rows.Err()
}

// Checks returns exact samples inside the requested window. Hour blocks
// straddling either edge must not leak checks outside it.
func (t *Trends) Checks(ctx context.Context, id, from, to int64) ([]check.Check, error) {
	cs, err := recent(ctx, t.DB.R, id, from, to+3600)
	out := cs[:0]
	for _, c := range cs {
		if c.At >= from && c.At <= to {
			out = append(out, c)
		}
	}
	return out, err
}

// New tiers store three samples in the existing blob. Offsets
// are relative to the bucket start (up to three hours), not a UTC hour.
func packSamples(b Bucket) []byte {
	if b.Samples == nil {
		return nil
	}
	var data []byte
	for _, c := range b.Samples {
		data = c.AppendFrom(data, b.Start)
	}
	return data
}

func (t *Trends) saved(ctx context.Context, id int64, r Range, from int64) (map[int64]Bucket, error) {
	out := map[int64]Bucket{}
	if r.Tier == 0 {
		return out, nil
	}
	rows, err := t.DB.R.QueryContext(ctx, "SELECT at,n,failed,p95 FROM trend WHERE monitor_id=? AND tier=? AND at>=?", id, r.Tier, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b Bucket
		var p []byte
		if err := rows.Scan(&b.Start, &b.N, &b.Failed, &p); err != nil {
			return nil, err
		}
		b.End = b.Start + r.Step
		b.Legacy = r.Tier <= 3
		if b.Legacy {
			if v, ok := check.UnpackPhases(p); ok {
				b.P95 = &v
			}
		} else if samples := check.Decode(b.Start/3600, p); len(samples) == 3 {
			b.Samples = (*[3]check.Check)(samples)
			b.P95 = &b.Samples[1].Phases
		}
		out[b.Start] = b
	}
	return out, rows.Err()
}

// Buckets reads exact rollups plus the still-open periods. Prefer fine
// periods wherever they cover all observations of a legacy interval.
func (t *Trends) Buckets(ctx context.Context, monitor int64, r Range, now int64) ([]Bucket, error) {
	first := (now - r.Span) / r.Step * r.Step
	saved, err := t.saved(ctx, monitor, r, first)
	if err != nil {
		return nil, err
	}
	rawFrom := max(first, now-keepRecent-3600)
	for at := range saved {
		rawFrom = max(rawFrom, at+r.Step)
	}
	if r.Tier == 0 {
		rawFrom = max(rawFrom, now-r.Span)
	}
	cs, err := t.Checks(ctx, monitor, rawFrom, now)
	if err != nil {
		return nil, err
	}
	var since int64
	if err := t.DB.R.QueryRowContext(ctx, "SELECT coalesce(first_check,created) FROM monitors WHERE id=?", monitor).Scan(&since); err != nil {
		return nil, err
	}
	live := group(cs, r.Step)
	for _, old := range legacyRanges {
		if old.Name != r.Name {
			continue
		}
		legacy, err := t.saved(ctx, monitor, old, first/old.Step*old.Step)
		if err != nil {
			return nil, err
		}
		for at, b := range legacy {
			n := 0
			for i := at; i < b.End; i += r.Step {
				if f, ok := saved[i]; ok {
					n += f.N
				} else {
					n += len(live[i])
				}
			}
			if n < b.N {
				saved[max(first, at)] = b
			}
		}
	}
	var out []Bucket
	for s := first; s <= now; {
		b, ok := saved[s]
		if r.Raw() {
			b = Bucket{Start: s, End: s + r.Step, N: len(live[s]), Raw: live[s]}
			for _, c := range b.Raw {
				if !c.OK() {
					b.Failed++
				}
			}
		} else if !ok {
			b = summarise(s, r.Step, live[s])
		}
		if b.N > 0 && since > b.Start && since < b.End {
			b.Start = since
		}
		out = append(out, b)
		s = b.End
	}
	return out, nil
}

// Roll saves finished periods and then deletes expired data. Saving first
// means nothing is lost when the app was off for a long time.
func (t *Trends) Roll(ctx context.Context, now int64) error {
	rows, err := t.DB.R.QueryContext(ctx, "SELECT DISTINCT monitor_id FROM recent")
	if err != nil {
		return err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if err := t.DB.Tx(ctx, func(tx *sql.Tx) error { return roll(ctx, tx, id, now) }); err != nil {
			return err
		}
	}
	err = t.DB.Tx(ctx, func(tx *sql.Tx) error {
		for _, r := range append(legacyRanges[:], Ranges[2:4]...) {
			if _, err := tx.Exec("DELETE FROM trend WHERE tier=? AND at<?", r.Tier, now-r.Span-r.Step); err != nil {
				return err
			}
		}
		_, err := tx.Exec("DELETE FROM outages WHERE opened IS NULL AND ended<?", now-keepOutages)
		return err
	})
	if err != nil {
		return err
	}
	// The pragma frees one page per step, so read it to the end.
	v, err := t.DB.W.QueryContext(ctx, "PRAGMA incremental_vacuum")
	if err != nil {
		return err
	}
	for v.Next() {
	}
	v.Close()
	return v.Err()
}

func roll(ctx context.Context, tx *sql.Tx, id, now int64) error {
	// Checks are timestamped at their start. Allow the full timeout plus
	// a minute for the result to be written before finalizing a bucket.
	var timeout int64
	if err := tx.QueryRowContext(ctx, "SELECT timeout FROM monitors WHERE id=?", id).Scan(&timeout); err != nil {
		return err
	}
	for _, r := range Ranges[2:4] {
		// Every rollup step is an integer number of hours. Exclude both
		// saved periods and the unsettled one before reading packed checks.
		end := (now - max(settle, timeout+60)) / r.Step * r.Step
		var from int64
		if err := tx.QueryRowContext(ctx, "SELECT coalesce(max(at)+?,0) FROM trend WHERE monitor_id=? AND tier=?", r.Step, id, r.Tier).Scan(&from); err != nil {
			return err
		}
		if from >= end {
			continue
		}
		cs, err := recent(ctx, tx, id, from, end)
		if err != nil {
			return err
		}
		for start, g := range group(cs, r.Step) {
			b := summarise(start, r.Step, g)
			p := packSamples(b)
			if _, err := tx.Exec("INSERT OR IGNORE INTO trend VALUES(?,?,?,?,?,?)", id, r.Tier, start, b.N, b.Failed, p); err != nil {
				return err
			}
		}
	}
	_, err := tx.Exec("DELETE FROM recent WHERE monitor_id=? AND hour<?", id, (now-keepRecent)/3600)
	return err
}
