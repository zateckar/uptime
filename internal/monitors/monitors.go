// Package monitors validates and stores monitor settings.
package monitors

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"monitor/internal/secret"
	"monitor/internal/store"
)

var Methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

var ErrNotFound = errors.New("not found")

// ErrReenter stops stored secrets from being sent to a different site.
var ErrReenter = errors.New("The address now points to another site. Enter the header values again, so stored values are not sent there.")

type Header struct{ Name, Value string }

type Monitor struct {
	ID, Workspace                                  int64
	Name, URL, Method, Expect, Keyword, Domain     string
	Every, Timeout, Redirects, Threshold, CertDays int
	Headers                                        []Header
	Channels                                       []int64
	Paused                                         bool
}

// Defaults returns the settings of a new monitor.
func Defaults() Monitor {
	return Monitor{Method: "GET", Expect: "200-299", Every: 60, Timeout: 10, Redirects: 5, Threshold: 3, CertDays: 14}
}

func (m Monitor) Host() string {
	u, err := url.Parse(m.URL)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// Origin returns scheme, host and port, with default ports filled in.
func Origin(u *url.URL) string {
	p := u.Port()
	if p == "" {
		p = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return u.Scheme + "://" + strings.ToLower(u.Hostname()) + ":" + p
}

func (m Monitor) origin() string {
	u, err := url.Parse(m.URL)
	if err != nil {
		return ""
	}
	return Origin(u)
}

func (m Monitor) HTTPS() bool { return strings.HasPrefix(m.URL, "https://") }

// SameTarget reports whether both settings check the same thing. If not, an
// ongoing outage says nothing about the new settings.
func (m Monitor) SameTarget(o Monitor) bool {
	return m.URL == o.URL && m.Method == o.Method && m.Expect == o.Expect && m.Keyword == o.Keyword &&
		m.Redirects == o.Redirects && m.Timeout == o.Timeout && slices.Equal(m.Headers, o.Headers)
}

type FieldErrors map[string]string

var refused = []string{"host", "content-length", "connection", "transfer-encoding", "upgrade", "te", "trailer", "proxy-connection", "keep-alive", "accept-encoding"}

func token(s string) bool {
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	return s != ""
}

// Validate normalises m and returns one message per invalid field.
func Validate(m *Monitor) FieldErrors {
	e := FieldErrors{}
	m.Name, m.URL, m.Expect = strings.TrimSpace(m.Name), strings.TrimSpace(m.URL), strings.ReplaceAll(m.Expect, " ", "")
	if m.Name == "" || len(m.Name) > 100 {
		e["name"] = "Enter a name of up to 100 characters."
	}
	u, err := url.Parse(m.URL)
	switch {
	case err != nil || u.Hostname() == "" || len(m.URL) > 2000 || (u.Scheme != "http" && u.Scheme != "https"):
		e["url"] = "Enter an address starting with http:// or https://."
	case u.User != nil:
		e["url"] = "Remove the user name and password. Use an Authorization header instead, which is stored encrypted."
	case strings.ContainsFunc(u.Hostname(), func(r rune) bool { return r > 127 }):
		e["url"] = "Use the encoded form of this name, starting with xn--."
	case u.Port() != "" && !port(u.Port()):
		e["url"] = "Use a port between 1 and 65535."
	default:
		u.Fragment = ""
		m.URL = u.String()
	}
	if !slices.Contains(Methods, m.Method) {
		e["method"] = "Choose a method from the list."
	}
	between := func(field string, v, lo, hi int, unit string) {
		if v < lo || v > hi {
			e[field] = fmt.Sprintf("Enter a number from %d to %d%s.", lo, hi, unit)
		}
	}
	between("every", m.Every, 30, 86400, " seconds")
	between("timeout", m.Timeout, 1, 60, " seconds")
	if e["timeout"] == "" && m.Timeout >= m.Every {
		e["timeout"] = "The timeout must be shorter than the interval."
	}
	between("redirects", m.Redirects, 0, 10, "")
	between("threshold", m.Threshold, 1, 20, "")
	between("cert_days", m.CertDays, 1, 90, " days")
	if _, err := ranges(m.Expect); err != nil {
		e["expect"] = "Enter status codes or ranges, such as 200-299,404."
	}
	if len(m.Keyword) > 500 {
		e["keyword"] = "Use up to 500 characters."
	} else if m.Keyword != "" && m.Method == "HEAD" {
		e["keyword"] = "HEAD responses have no body. Use GET to check for text."
	}
	seen := map[string]bool{}
	for _, h := range m.Headers {
		n := strings.ToLower(h.Name)
		switch {
		case !token(h.Name):
			e["headers"] = fmt.Sprintf("%q is not a valid header name.", h.Name)
		case slices.Contains(refused, n):
			e["headers"] = h.Name + " is set automatically and cannot be changed."
		case strings.ContainsAny(h.Value, "\r\n\x00"):
			e["headers"] = "The value of " + h.Name + " must be a single line."
		case seen[n]:
			e["headers"] = h.Name + " is listed twice."
		case len(h.Value) > 8000:
			e["headers"] = "The value of " + h.Name + " is too long."
		}
		seen[n] = true
	}
	if len(m.Headers) > 20 {
		e["headers"] = "Use up to 20 headers."
	}
	return e
}

func port(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535
}

func ranges(s string) (out [][2]int, err error) {
	for _, p := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(p, "-")
		if !isRange {
			hi = lo
		}
		a, err1 := strconv.Atoi(lo)
		b, err2 := strconv.Atoi(hi)
		if err1 != nil || err2 != nil || a < 100 || b > 599 || a > b {
			return nil, errors.New("invalid status range")
		}
		out = append(out, [2]int{a, b})
	}
	return out, nil
}

// StatusOK reports whether code is one of the expected statuses.
func StatusOK(expect string, code int) bool {
	rs, _ := ranges(expect)
	for _, r := range rs {
		if code >= r[0] && code <= r[1] {
			return true
		}
	}
	return false
}

// IsIP reports whether the monitor addresses a host by number.
func (m Monitor) IsIP() bool {
	_, err := netip.ParseAddr(m.Host())
	return err == nil
}

type Repo struct {
	DB  *store.DB
	Box *secret.Box
	Now func() time.Time
}

func (r *Repo) now() int64 {
	if r.Now != nil {
		return r.Now().Unix()
	}
	return time.Now().Unix()
}

func headerRow(id int64, name string) string { return fmt.Sprintf("%d/%s", id, strings.ToLower(name)) }

// Save creates or updates a monitor. Header names in keep retain their stored
// value. If the settings now check something else, an ongoing outage ends.
func (r *Repo) Save(ctx context.Context, m *Monitor, keep []string) error {
	return r.DB.Tx(ctx, func(tx *sql.Tx) error {
		var old Monitor
		if m.ID == 0 {
			res, err := tx.Exec(`INSERT INTO monitors(workspace_id,name,url,method,every,timeout,expect,keyword,redirects,threshold,cert_days,created)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, m.Workspace, m.Name, m.URL, m.Method, m.Every, m.Timeout, m.Expect, m.Keyword, m.Redirects, m.Threshold, m.CertDays, r.now())
			if err != nil {
				return err
			}
			m.ID, _ = res.LastInsertId()
		} else {
			list, err := r.query(ctx, tx, true, "id=? AND workspace_id=? AND deleted IS NULL", m.ID, m.Workspace)
			if err != nil {
				return err
			}
			if len(list) == 0 {
				return ErrNotFound
			}
			old = list[0]
			m.Paused = old.Paused
			if _, err := tx.Exec(`UPDATE monitors SET name=?,url=?,method=?,every=?,timeout=?,expect=?,keyword=?,redirects=?,threshold=?,cert_days=?,
				domain=CASE WHEN url=? THEN domain END WHERE id=?`, m.Name, m.URL, m.Method, m.Every, m.Timeout, m.Expect, m.Keyword,
				m.Redirects, m.Threshold, m.CertDays, m.URL, m.ID); err != nil {
				return err
			}
			if old.Host() != m.Host() || old.HTTPS() != m.HTTPS() {
				for _, t := range []string{"certificates", "dns"} {
					if _, err := tx.Exec("DELETE FROM "+t+" WHERE monitor_id=?", m.ID); err != nil {
						return err
					}
				}
			}
		}
		for _, h := range old.Headers {
			for _, k := range keep {
				if strings.EqualFold(k, h.Name) && !slices.ContainsFunc(m.Headers, func(n Header) bool { return strings.EqualFold(n.Name, h.Name) }) {
					if old.origin() != m.origin() {
						return ErrReenter
					}
					m.Headers = append(m.Headers, h)
				}
			}
		}
		slices.SortFunc(m.Headers, func(a, b Header) int { return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)) })
		if _, err := tx.Exec("DELETE FROM monitor_headers WHERE monitor_id=?", m.ID); err != nil {
			return err
		}
		for _, h := range m.Headers {
			if _, err := tx.Exec("INSERT INTO monitor_headers VALUES(?,?,?)", m.ID, h.Name, r.Box.Seal("header", headerRow(m.ID, h.Name), []byte(h.Value))); err != nil {
				return err
			}
		}
		if _, err := tx.Exec("DELETE FROM monitor_channels WHERE monitor_id=?", m.ID); err != nil {
			return err
		}
		for _, c := range m.Channels {
			res, err := tx.Exec("INSERT INTO monitor_channels SELECT workspace_id,?,id FROM channels WHERE id=? AND workspace_id=? AND deleted IS NULL", m.ID, c, m.Workspace)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return ErrNotFound
			}
		}
		if old.ID != 0 && !old.SameTarget(*m) {
			return EndOutage(tx, m.ID, r.now())
		}
		return nil
	})
}

// EndOutage closes an ongoing outage without a recovery alert.
func EndOutage(tx *sql.Tx, id, now int64) error {
	_, err := tx.Exec("UPDATE outages SET ended=?,by_pause=1 WHERE monitor_id=? AND ended IS NULL", now, id)
	return err
}

type queryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func (r *Repo) query(ctx context.Context, q queryer, secrets bool, where string, args ...any) ([]Monitor, error) {
	rows, err := q.QueryContext(ctx, `SELECT id,workspace_id,name,url,method,every,timeout,expect,keyword,redirects,threshold,cert_days,coalesce(domain,''),paused IS NOT NULL
		FROM monitors WHERE `+where+" ORDER BY name COLLATE NOCASE,id", args...)
	if err != nil {
		return nil, err
	}
	var out []Monitor
	index := map[int64]int{}
	for rows.Next() {
		var m Monitor
		if err := rows.Scan(&m.ID, &m.Workspace, &m.Name, &m.URL, &m.Method, &m.Every, &m.Timeout, &m.Expect, &m.Keyword, &m.Redirects,
			&m.Threshold, &m.CertDays, &m.Domain, &m.Paused); err != nil {
			rows.Close()
			return nil, err
		}
		index[m.ID] = len(out)
		out = append(out, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil || len(out) == 0 {
		return out, err
	}
	sub := "IN (SELECT id FROM monitors WHERE " + where + ")"

	hs, err := q.QueryContext(ctx, "SELECT monitor_id,name,value FROM monitor_headers WHERE monitor_id "+sub+" ORDER BY monitor_id,name", args...)
	if err != nil {
		return nil, err
	}
	defer hs.Close()
	for hs.Next() {
		var id int64
		var h Header
		var v []byte
		if err := hs.Scan(&id, &h.Name, &v); err != nil {
			return nil, err
		}
		if secrets {
			p, err := r.Box.Open("header", headerRow(id, h.Name), v)
			if err != nil {
				return nil, err
			}
			h.Value = string(p)
		}
		if i, ok := index[id]; ok {
			out[i].Headers = append(out[i].Headers, h)
		}
	}
	if err := hs.Err(); err != nil {
		return nil, err
	}
	hs.Close()
	cs, err := q.QueryContext(ctx, "SELECT monitor_id,channel_id FROM monitor_channels WHERE monitor_id "+sub+" ORDER BY channel_id", args...)
	if err != nil {
		return nil, err
	}
	defer cs.Close()
	for cs.Next() {
		var id, c int64
		if err := cs.Scan(&id, &c); err != nil {
			return nil, err
		}
		if i, ok := index[id]; ok {
			out[i].Channels = append(out[i].Channels, c)
		}
	}
	return out, cs.Err()
}

// Get returns a monitor of a workspace. Header values are empty unless secrets is set.
func (r *Repo) Get(ctx context.Context, workspace, id int64, secrets bool) (Monitor, error) {
	l, err := r.query(ctx, r.DB.R, secrets, "id=? AND workspace_id=? AND deleted IS NULL", id, workspace)
	if err != nil {
		return Monitor{}, err
	}
	if len(l) == 0 {
		return Monitor{}, ErrNotFound
	}
	return l[0], nil
}

func (r *Repo) List(ctx context.Context, workspace int64, q string) ([]Monitor, error) {
	like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
	return r.query(ctx, r.DB.R, false, `workspace_id=? AND deleted IS NULL AND (name LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\')`, workspace, like, like)
}

// Active returns every monitor that should run, with its secrets.
func (r *Repo) Active(ctx context.Context) ([]Monitor, error) {
	return r.query(ctx, r.DB.R, true, "deleted IS NULL AND paused IS NULL")
}

// ActiveOne returns a monitor that should run, or ErrNotFound.
func (r *Repo) ActiveOne(ctx context.Context, id int64) (Monitor, error) {
	return r.active(ctx, r.DB.R, id)
}

// ActiveTx is ActiveOne within a transaction.
func (r *Repo) ActiveTx(ctx context.Context, tx *sql.Tx, id int64) (Monitor, error) {
	return r.active(ctx, tx, id)
}

func (r *Repo) active(ctx context.Context, q queryer, id int64) (Monitor, error) {
	l, err := r.query(ctx, q, true, "id=? AND deleted IS NULL AND paused IS NULL", id)
	if err != nil {
		return Monitor{}, err
	}
	if len(l) == 0 {
		return Monitor{}, ErrNotFound
	}
	return l[0], nil
}

// Delete removes settings, secrets and measurements. The name, incidents and
// alerts remain.
func (r *Repo) Delete(ctx context.Context, workspace, id int64) error {
	return r.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := r.now()
		res, err := tx.Exec("UPDATE monitors SET deleted=?,url='',keyword='',domain=NULL WHERE id=? AND workspace_id=? AND deleted IS NULL", now, id, workspace)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := EndOutage(tx, id, now); err != nil {
			return err
		}
		for _, t := range []string{"monitor_headers", "monitor_channels", "recent", "trend", "certificates", "dns"} {
			if _, err := tx.Exec("DELETE FROM "+t+" WHERE monitor_id=?", id); err != nil {
				return err
			}
		}
		return nil
	})
}
