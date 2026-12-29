package enrich

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"monitor/internal/monitors"
)

const cooldown = 300 // seconds

type Refresh struct {
	Pending bool
	Next    int64
}

// Monitors in one workspace share the cooldown for a registered domain.
// An unsupported TLD alone is not a registered domain.
const refreshSQL = `SELECT r.kind,max(r.pending),max(r.requested)
	FROM monitors target JOIN monitors m ON m.workspace_id=target.workspace_id
	JOIN refreshes r ON r.monitor_id=m.id
	WHERE target.id=? AND m.deleted IS NULL AND (m.id=target.id OR
		(r.kind='domain' AND m.paused IS NULL AND m.domain=target.domain AND instr(m.domain,'.')>0))
	GROUP BY r.kind`

// Refreshes reports only pending requests and active cooldowns.
func (e *Enricher) Refreshes(ctx context.Context, id int64) (map[string]Refresh, error) {
	rows, err := e.DB.R.QueryContext(ctx, refreshSQL, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]Refresh)
	for rows.Next() {
		var kind string
		var r Refresh
		if err := rows.Scan(&kind, &r.Pending, &r.Next); err != nil {
			return nil, err
		}
		r.Next += cooldown
		if r.Pending || r.Next > e.now() {
			out[kind] = r
		}
	}
	return out, rows.Err()
}

// Request queues work for the same bounded workers as scheduled lookups.
// The write transaction serializes concurrent clicks across users.
func (e *Enricher) Request(ctx context.Context, m monitors.Monitor, kind string) (bool, error) {
	if (kind != "dns" && kind != "domain") || m.IsIP() || !strings.Contains(m.Host(), ".") {
		return false, monitors.ErrNotFound
	}
	var queued bool
	err := e.DB.Tx(ctx, func(tx *sql.Tx) error {
		var active bool
		err := tx.QueryRow("SELECT paused IS NULL FROM monitors WHERE id=? AND workspace_id=? AND url=? AND deleted IS NULL", m.ID, m.Workspace, m.URL).Scan(&active)
		if errors.Is(err, sql.ErrNoRows) || err == nil && !active {
			return monitors.ErrNotFound
		}
		if err != nil {
			return err
		}
		now := e.now()
		var blocked bool
		if err := tx.QueryRow("SELECT EXISTS("+refreshSQL+" HAVING r.kind=? AND (max(r.pending)=1 OR max(r.requested)>?))",
			m.ID, kind, now-cooldown).Scan(&blocked); err != nil || blocked {
			return err
		}
		_, err = tx.Exec("INSERT OR REPLACE INTO refreshes VALUES(?,?,?,1)", m.ID, kind, now)
		queued = err == nil
		return err
	})
	if err == nil && queued {
		e.Wake()
	}
	return queued, err
}

type job struct {
	monitors.Monitor
	Manual bool
}

func (e *Enricher) due(ctx context.Context, kind, join, condition string) (out []job, err error) {
	rows, err := e.DB.R.QueryContext(ctx, `SELECT m.id,m.url,coalesce(m.domain,''),coalesce(r.pending,0)
		FROM monitors m LEFT JOIN refreshes r ON r.monitor_id=m.id AND r.kind=? `+join+`
		WHERE m.deleted IS NULL AND m.paused IS NULL AND (r.pending=1 OR `+condition+`)
		ORDER BY r.pending=1 DESC, m.id`, kind, e.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m job
		if err := rows.Scan(&m.ID, &m.URL, &m.Domain, &m.Manual); err != nil {
			return nil, err
		}
		if !m.IsIP() && strings.Contains(m.Host(), ".") {
			out = append(out, m)
		}
	}
	return out, rows.Err()
}

// Do not consume a request received during a scheduled lookup.
func (e *Enricher) finish(ctx context.Context, m job, kind string) error {
	if !m.Manual {
		return nil
	}
	_, err := e.DB.W.ExecContext(ctx, `UPDATE refreshes SET pending=0 WHERE monitor_id=? AND kind=?
		AND EXISTS(SELECT 1 FROM monitors WHERE id=? AND url=? AND paused IS NULL AND deleted IS NULL)`, m.ID, kind, m.ID, m.URL)
	return err
}
