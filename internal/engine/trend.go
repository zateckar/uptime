// Package engine schedules checks, records outages and keeps trends.
package engine

import (
	"context"
	"database/sql"
	"errors"

	"monitor/internal/check"
	"monitor/internal/store"
)

// Range is a time range on the graph. Tier 0 is computed from recent checks.
type Range struct {
	Name       string
	Span, Step int64
	Tier       int
}

var Ranges = [4]Range{
	{"24h", 86400, 900, 0},
	{"7d", 7 * 86400, 7200, 1},
	{"30d", 30 * 86400, 21600, 2},
	{"90d", 90 * 86400, 86400, 3},
}

const (
	keepRecent  = 25 * 3600  // seconds; a day plus time to save the daily period
	keepOutages = 90 * 86400 // for outages that never became incidents
	settle      = 120        // wait for checks that were running when a period ended
)

// Bucket summarises one period. P95 holds the phases of the passing check at
// the 95th percentile, or nil when no check passed.
type Bucket struct {
	Start, End int64
	N, Failed  int
	P95        *[check.Phases]uint16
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
	if cs := check.Decode(h, b); len(cs) > 0 {
		return cs[len(cs)-1].At, err
	}
	return 0, err
}

func recent(ctx context.Context, q queryer, monitor, from int64) (out []check.Check, err error) {
	rows, err := q.QueryContext(ctx, "SELECT hour,checks FROM recent WHERE monitor_id=? AND hour>=? ORDER BY hour", monitor, from/3600)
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

// Last returns the newest n checks, oldest first.
func (t *Trends) Last(ctx context.Context, monitor int64, n int) ([]check.Check, error) {
	rows, err := t.DB.R.QueryContext(ctx, "SELECT hour,checks FROM recent WHERE monitor_id=? ORDER BY hour DESC", monitor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []check.Check
	for len(out) < n && rows.Next() {
		var h int64
		var b []byte
		if err := rows.Scan(&h, &b); err != nil {
			return nil, err
		}
		out = append(check.Decode(h, b), out...)
	}
	return out[max(len(out)-n, 0):], rows.Err()
}

func summarise(start, step int64, cs []check.Check) Bucket {
	b := Bucket{Start: start, End: start + step, N: len(cs)}
	for _, c := range cs {
		if !c.OK() {
			b.Failed++
		}
	}
	if p, ok := check.P95(cs); ok {
		b.P95 = &p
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

// Buckets returns every period of a range, including empty ones.
func (t *Trends) Buckets(ctx context.Context, monitor int64, r Range, now int64) ([]Bucket, error) {
	first := (now - r.Span) / r.Step * r.Step
	saved := map[int64]Bucket{}
	if r.Tier > 0 {
		rows, err := t.DB.R.QueryContext(ctx, "SELECT at,n,failed,p95 FROM trend WHERE monitor_id=? AND tier=? AND at>=?", monitor, r.Tier, first)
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
			if v, ok := check.UnpackPhases(p); ok {
				b.P95 = &v
			}
			b.End = b.Start + r.Step
			saved[b.Start] = b
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	cs, err := recent(ctx, t.DB.R, monitor, max(first, now-keepRecent-3600))
	if err != nil {
		return nil, err
	}
	live := group(cs, r.Step)
	var out []Bucket
	for s := first; s <= now; s += r.Step {
		if b, ok := saved[s]; ok {
			out = append(out, b)
		} else {
			out = append(out, summarise(s, r.Step, live[s]))
		}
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
		for _, r := range Ranges[1:] {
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
	cs, err := recent(ctx, tx, id, 0)
	if err != nil {
		return err
	}
	for _, r := range Ranges[1:] {
		var saved int64
		if err := tx.QueryRow("SELECT coalesce(max(at),-1) FROM trend WHERE monitor_id=? AND tier=?", id, r.Tier).Scan(&saved); err != nil {
			return err
		}
		for start, g := range group(cs, r.Step) {
			if start <= saved || start+r.Step+settle > now {
				continue
			}
			b := summarise(start, r.Step, g)
			var p []byte
			if b.P95 != nil {
				p = check.PackPhases(*b.P95)
			}
			if _, err := tx.Exec("INSERT OR IGNORE INTO trend VALUES(?,?,?,?,?,?)", id, r.Tier, start, b.N, b.Failed, p); err != nil {
				return err
			}
		}
	}
	_, err = tx.Exec("DELETE FROM recent WHERE monitor_id=? AND (hour+1)*3600<=?", id, now-keepRecent)
	return err
}
