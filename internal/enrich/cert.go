// Package enrich keeps certificate, DNS and domain details.
package enrich

import (
	"context"
	"database/sql"
	"errors"
	"strings"

	"monitor/internal/monitors"
	"monitor/internal/probe"
	"monitor/internal/store"
)

// Certificate is the stored state of a monitor's certificate.
type Certificate struct {
	Seen, Verified, NotBefore, NotAfter              int64
	Missed                                           bool
	Subject, Issuer, Serial, Protocol, Cipher, Error string
	SANs                                             []string
	Fingerprint                                      []byte
}

// SaveCert stores the certificate of a check and queues expiry warnings. Each
// channel is warned once per certificate. It reports whether alerts were added.
func SaveCert(tx *sql.Tx, m monitors.Monitor, c *probe.Cert, now int64) (bool, error) {
	if c == nil {
		if !m.HTTPS() {
			return false, nil
		}
		_, err := tx.Exec("UPDATE certificates SET missed=1 WHERE monitor_id=? AND missed=0", m.ID)
		return false, err
	}
	// A check can receive a new, invalid certificate, or fail HTTP after
	// verifying TLS. Track observation and successful verification separately.
	// A matching fingerprint identifies the same immutable certificate.
	// Refresh the observation and connection fields on every check.
	res, err := tx.Exec(`UPDATE certificates SET seen=?1,protocol=?2,cipher=?3,error=?4,missed=0,
        verified=CASE WHEN ?4='' THEN ?1 ELSE verified END
        WHERE monitor_id=?5 AND fingerprint=?6 AND not_after=?7`, now, c.Protocol, c.Cipher, c.Error, m.ID, c.Fingerprint[:], c.NotAfter.Unix())
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_, err = tx.Exec(`INSERT INTO certificates(monitor_id,seen,not_before,not_after,subject,issuer,sans,serial,protocol,cipher,fingerprint,error,verified)
		VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,CASE WHEN ?12='' THEN ?2 END)
		ON CONFLICT(monitor_id) DO UPDATE SET seen=?2,not_before=?3,not_after=?4,subject=?5,issuer=?6,sans=?7,
		serial=?8,protocol=?9,cipher=?10,fingerprint=?11,error=?12,missed=0,verified=coalesce(excluded.verified,verified)`,
			m.ID, now, c.NotBefore.Unix(), c.NotAfter.Unix(), c.Subject, c.Issuer, strings.Join(c.SANs, "\n"),
			c.Serial, c.Protocol, c.Cipher, c.Fingerprint[:], c.Error)
		if err != nil {
			return false, err
		}
	}
	end := c.NotAfter.Unix()
	if c.Error != "" || end <= now || end-now > int64(m.CertDays)*86400 {
		return false, nil
	}
	res, err = tx.Exec(`INSERT OR IGNORE INTO alerts(monitor_id,channel_id,kind,created,next_at,fingerprint,cert_end)
		SELECT monitor_id,channel_id,3,?,?,?,? FROM monitor_channels WHERE monitor_id=?`, now, now, c.Fingerprint[:], end, m.ID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// LoadCert returns nil when no certificate has been seen.
func LoadCert(ctx context.Context, db *store.DB, monitor int64) (*Certificate, error) {
	var c Certificate
	var sans string
	err := db.R.QueryRowContext(ctx, "SELECT seen,not_before,not_after,subject,issuer,sans,serial,protocol,cipher,fingerprint,error,missed,coalesce(verified,0) FROM certificates WHERE monitor_id=?", monitor).
		Scan(&c.Seen, &c.NotBefore, &c.NotAfter, &c.Subject, &c.Issuer, &sans, &c.Serial, &c.Protocol, &c.Cipher, &c.Fingerprint, &c.Error, &c.Missed, &c.Verified)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if sans != "" {
		c.SANs = strings.Split(sans, "\n")
	}
	return &c, err
}

// ExpiringCerts returns the days left for monitors of a workspace whose
// certificate is inside its warning window.
func ExpiringCerts(ctx context.Context, db *store.DB, workspace, now int64) (map[int64]int, error) {
	rows, err := db.R.QueryContext(ctx, `SELECT m.id,(c.not_after-?)/86400 FROM monitors m JOIN certificates c ON c.monitor_id=m.id
		WHERE m.workspace_id=? AND m.deleted IS NULL AND c.not_after-?<=m.cert_days*86400`, now, workspace, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var d int
		if err := rows.Scan(&id, &d); err != nil {
			return nil, err
		}
		out[id] = d
	}
	return out, rows.Err()
}
