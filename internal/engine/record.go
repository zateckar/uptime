package engine

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"monitor/internal/check"
	"monitor/internal/enrich"
	"monitor/internal/monitors"
	"monitor/internal/probe"
	"monitor/internal/store"
)

// Kinds of alert.
const (
	AlertDown = iota + 1
	AlertRecovered
	AlertCert
)

// Outage runs from the first failed check to the next passing one. It is an
// incident once Opened is set. Zero times mean "not yet".
type Outage struct {
	ID, Monitor, Started, Ended, Opened int64
	Fails                               int
	Code                                uint16
	ByPause                             bool
}

type State int

const (
	Down State = iota
	Failing
	Up
	Pending
	Paused
)

func (s State) String() string {
	return [...]string{"Down", "Failing", "Up", "Waiting", "Paused"}[s]
}

// StateOf derives a monitor's state.
func StateOf(paused bool, o *Outage, checked bool) State {
	switch {
	case paused:
		return Paused
	case o != nil && o.Opened > 0:
		return Down
	case o != nil:
		return Failing
	case !checked:
		return Pending
	}
	return Up
}

type Engine struct {
	DB     *store.DB
	Repo   *monitors.Repo
	Trends *Trends
	Probe  func(context.Context, monitors.Monitor) probe.Result
	Now    func() time.Time
	Wake   func() // called when alerts are waiting

	sched
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

// Record stores a result together with everything that follows from it, in one
// transaction. Results of monitors that changed meanwhile are dropped.
func (e *Engine) Record(ctx context.Context, m monitors.Monitor, r probe.Result) error {
	alerts := false
	err := e.DB.Tx(ctx, func(tx *sql.Tx) error {
		// The check already holds the settings. Revalidate under the writer
		// lock without loading (and decrypting) them a second time.
		var current bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM monitors WHERE id=? AND workspace_id=? AND revision=?
            AND deleted IS NULL AND paused IS NULL)`, m.ID, m.Workspace, m.Revision).Scan(&current); err != nil || !current {
			return err
		}
		if r.SkipAAAA != "" && r.SkipAAAA != m.SkipAAAA {
			if _, err := tx.ExecContext(ctx, "UPDATE monitors SET skip_aaaa=? WHERE id=?", r.SkipAAAA, m.ID); err != nil {
				return err
			}
		}
		a, err := e.outage(ctx, tx, m, r.Check)
		if err != nil {
			return err
		}
		if err := e.Trends.Append(ctx, tx, m.ID, r.Check); err != nil {
			return err
		}
		b, err := enrich.SaveCert(tx, m, r.Cert, e.now().Unix())
		alerts = a || b
		return err
	})
	if err == nil && alerts && e.Wake != nil {
		e.Wake()
	}
	return err
}

func (e *Engine) outage(ctx context.Context, tx *sql.Tx, m monitors.Monitor, c check.Check) (alerts bool, err error) {
	o, err := scanOutage(tx.QueryRow(outageSQL+" WHERE monitor_id=? AND ended IS NULL", m.ID))
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	// Only an unconfirmed failure needs the previous timestamp. Do not
	// combine failures across a long gap when nobody was watching.
	if o.ID != 0 && o.Opened == 0 {
		last, err := newest(ctx, tx, m.ID)
		if err != nil {
			return false, err
		}
		if last < o.Started {
			last = o.Started + int64(o.Fails-1)*int64(m.Every)
		}
		if c.At-last > missed(m.Every) {
			if _, err := tx.Exec("UPDATE outages SET ended=? WHERE id=?", last+int64(m.Every), o.ID); err != nil {
				return false, err
			}
			o = Outage{}
		}
	}
	if o.ID == 0 {
		if c.OK() {
			return false, nil
		}
		res, err := tx.Exec("INSERT INTO outages(monitor_id,started,fails,code) VALUES(?,?,0,?)", m.ID, c.At, c.Code)
		if err != nil {
			return false, err
		}
		o.ID, _ = res.LastInsertId()
	}

	now := e.now().Unix()
	if c.OK() {
		if _, err := tx.Exec("UPDATE outages SET ended=? WHERE id=?", c.At, o.ID); err != nil || o.Opened == 0 {
			return false, err
		}
		return alert(tx, m.ID, o.ID, AlertRecovered, now)
	}
	o.Fails++
	if o.Opened == 0 { // the cause is fixed once the incident opens
		if _, err := tx.Exec("UPDATE outages SET fails=?,code=? WHERE id=?", o.Fails, c.Code, o.ID); err != nil {
			return false, err
		}
		if o.Fails >= m.Threshold {
			if _, err := tx.Exec("UPDATE outages SET opened=? WHERE id=?", now, o.ID); err != nil {
				return false, err
			}
			return alert(tx, m.ID, o.ID, AlertDown, now)
		}
		return false, nil
	}
	_, err = tx.Exec("UPDATE outages SET fails=? WHERE id=?", o.Fails, o.ID)
	return false, err
}

func alert(tx *sql.Tx, monitor, outage int64, kind int, now int64) (bool, error) {
	res, err := tx.Exec("INSERT INTO alerts(monitor_id,channel_id,outage_id,kind,created,next_at) SELECT monitor_id,channel_id,?,?,?,? FROM monitor_channels WHERE monitor_id=?",
		outage, kind, now, now, monitor)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

const outageSQL = "SELECT id,monitor_id,started,coalesce(ended,0),coalesce(opened,0),fails,code,by_pause FROM outages"

func scanOutage(r interface{ Scan(...any) error }) (o Outage, err error) {
	err = r.Scan(&o.ID, &o.Monitor, &o.Started, &o.Ended, &o.Opened, &o.Fails, &o.Code, &o.ByPause)
	return
}

func (e *Engine) outages(ctx context.Context, where string, args ...any) (out []Outage, err error) {
	rows, err := e.DB.R.QueryContext(ctx, outageSQL+" WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		o, err := scanOutage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// WorkspaceOutages groups the current state and recent history for the sidebar.
func (e *Engine) WorkspaceOutages(ctx context.Context, workspace, from int64) (map[int64]*Outage, map[int64][]Outage, error) {
	l, err := e.outages(ctx, "(ended IS NULL OR ended>?) AND monitor_id IN (SELECT id FROM monitors WHERE workspace_id=? AND deleted IS NULL)", from, workspace)
	open := map[int64]*Outage{}
	history := map[int64][]Outage{}
	for i, o := range l {
		if o.Ended == 0 {
			open[o.Monitor] = &l[i]
		}
		history[o.Monitor] = append(history[o.Monitor], o)
	}
	return open, history, err
}

// OutagesSince returns a monitor's outages that touch the time after from, oldest first.
func (e *Engine) OutagesSince(ctx context.Context, monitor, from int64) ([]Outage, error) {
	return e.outages(ctx, "monitor_id=? AND (ended IS NULL OR ended>?) ORDER BY started,id", monitor, from)
}

// Pause stops or resumes checks. Pausing ends an outage without a recovery alert.
func (e *Engine) Pause(ctx context.Context, workspace, id int64, on bool) error {
	err := e.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := e.now().Unix()
		q, args := "UPDATE monitors SET paused=NULL WHERE id=? AND workspace_id=? AND deleted IS NULL", []any{id, workspace}
		if on {
			q, args = "UPDATE monitors SET paused=coalesce(paused,?) WHERE id=? AND workspace_id=? AND deleted IS NULL", []any{now, id, workspace}
		}
		res, err := tx.Exec(q, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return monitors.ErrNotFound
		}
		if on {
			return monitors.EndOutage(tx, id, now)
		}
		return nil
	})
	if err == nil {
		e.Reload(id)
	}
	return err
}
