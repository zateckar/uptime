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
	Seen, NotBefore, NotAfter                        int64
	Subject, Issuer, Serial, Protocol, Cipher, Error string
	SANs                                             []string
	Fingerprint                                      []byte
}

// SaveCert stores the certificate of a check and queues expiry warnings. Each
// channel is warned once per certificate. It reports whether alerts were added.
func SaveCert(tx *sql.Tx, m monitors.Monitor, c *probe.Cert, now int64) (bool, error) {
	if c == nil {
		return false, nil // the connection failed earlier, or the monitor uses HTTP
	}
	var fp []byte
	var seen int64
	var msg string
	err := tx.QueryRow("SELECT fingerprint,seen,error FROM certificates WHERE monitor_id=?", m.ID).Scan(&fp, &seen, &msg)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if string(fp) != string(c.Fingerprint[:]) || msg != c.Error || now-seen >= 86400 {
		_, err := tx.Exec("INSERT OR REPLACE INTO certificates VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", m.ID, now, c.NotBefore.Unix(), c.NotAfter.Unix(),
			c.Subject, c.Issuer, strings.Join(c.SANs, "\n"), c.Serial, c.Protocol, c.Cipher, c.Fingerprint[:], c.Error)
		if err != nil {
			return false, err
		}
	}
	end := c.NotAfter.Unix()
	if c.Error != "" || end <= now || end-now > int64(m.CertDays)*86400 {
		return false, nil
	}
	res, err := tx.Exec(`INSERT OR IGNORE INTO alerts(monitor_id,channel_id,kind,created,next_at,fingerprint,cert_end)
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
	err := db.R.QueryRowContext(ctx, "SELECT seen,not_before,not_after,subject,issuer,sans,serial,protocol,cipher,fingerprint,error FROM certificates WHERE monitor_id=?", monitor).
		Scan(&c.Seen, &c.NotBefore, &c.NotAfter, &c.Subject, &c.Issuer, &sans, &c.Serial, &c.Protocol, &c.Cipher, &c.Fingerprint, &c.Error)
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
