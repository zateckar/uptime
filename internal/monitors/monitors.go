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
	"unicode/utf8"

	"monitor/internal/secret"
	"monitor/internal/store"
	"monitor/internal/variables"
)

const MaxInterval = 86400

var Methods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

var ErrNotFound = errors.New("not found")

// ErrReenter stops stored secrets from being sent to a different site.
var ErrReenter = errors.New("The address now points to another site. Enter the header values again, so stored values are not sent there.")
var ErrReenterBody = errors.New("The address now points to another site. Enter the request body again or remove it.")

type Header struct{ Name, Value string }

type Monitor struct {
	HasRefs                                        bool
	URLTemplate                                    string
	SecretValues                                   []string
	SecretRules                                    []string
	SkipAAAA                                       string // newline-delimited hostnames learned by this revision
	ID, Workspace, Revision                        int64
	Name, URL, Method, Expect, Keyword, Domain     string
	Every, Timeout, Redirects, Threshold, CertDays int
	Headers                                        []Header
	Body                                           string
	HasBody                                        bool // also set when the stored body is withheld
	Channels                                       []int64
	Paused                                         bool
}

// Defaults returns the settings of a new monitor.
func Defaults() Monitor {
	return Monitor{Method: "GET", Expect: "200-299", Every: 60, Timeout: 10, Redirects: 0, Threshold: 3, CertDays: 14}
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
		m.Redirects == o.Redirects && m.Timeout == o.Timeout && m.Body == o.Body && slices.Equal(m.Headers, o.Headers)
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
	case variables.Has(m.URL) && len(m.URL) <= 2000: // validated with the other settings in Save
	case err != nil || u.Hostname() == "" || len(m.URL) > 2000 || (u.Scheme != "http" && u.Scheme != "https"):
		e["url"] = "Enter an address starting with http:// or https://."
	case u.User != nil:
		e["url"] = "Remove the user name and password. Use an Authorization header instead, which is stored encrypted."
	case strings.ContainsFunc(u.Hostname(), func(r rune) bool { return r > 127 }):
		e["url"] = "Use the encoded form of this name, starting with xn--."
	case !ValidPort(u.Port()):
		e["url"] = "Use a port between 1 and 65535."
	default:
		u.Fragment = ""
		m.URL = u.String()
	}
	if !slices.Contains(Methods, m.Method) {
		e["method"] = "Choose a method from the list."
	}
	switch {
	case (m.Body != "" || m.HasBody) && (m.Method == "GET" || m.Method == "HEAD"):
		e["body"] = "Remove the request body or choose a method other than GET or HEAD."
	case len(m.Body) > 16<<10:
		e["body"] = "Use up to 16 KiB for the request body."
	case !utf8.ValidString(m.Body) || strings.ContainsRune(m.Body, 0):
		e["body"] = "Use UTF-8 text without null characters."
	}
	between := func(field string, v, lo, hi int, unit string) {
		if v < lo || v > hi {
			e[field] = fmt.Sprintf("Enter a number from %d to %d%s.", lo, hi, unit)
		}
	}
	between("every", m.Every, 30, MaxInterval, " seconds")
	between("timeout", m.Timeout, 1, MaxInterval-1, " seconds")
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

// ValidPort accepts the scheme default or an explicit TCP port.
func ValidPort(s string) bool {
	if s == "" {
		return true
	}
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
	OnSave func(Monitor)
	DB     *store.DB
	Box    *secret.Box
	Now    func() time.Time
}

func (r *Repo) now() int64 {
	if r.Now != nil {
		return r.Now().Unix()
	}
	return time.Now().Unix()
}

func headerRow(id int64, name string) string { return fmt.Sprintf("%d/%s", id, strings.ToLower(name)) }

// Save creates or updates a monitor. Header names in keep retain their stored
// value. An empty Body with HasBody set retains the encrypted body.
// If the settings now check something else, an ongoing outage ends.
func (r *Repo) Save(ctx context.Context, dst *Monitor, keep []string) error {
	return r.SaveAs(ctx, dst, keep, false)
}
func (r *Repo) SaveAs(ctx context.Context, dst *Monitor, keep []string, owner bool) error {
	m := *dst
	err := r.DB.Tx(ctx, func(tx *sql.Tx) error { return r.saveTx(ctx, tx, &m, keep, owner) })
	if err == nil {
		*dst = m
		if r.OnSave != nil {
			r.OnSave(m)
		}
	}
	return err
}
func (r *Repo) saveTx(ctx context.Context, tx *sql.Tx, m *Monitor, keep []string, owner bool) error {
	m.SkipAAAA = ""
	m.Headers = slices.Clone(m.Headers)
	set := &variables.Set{Tx: tx, Box: r.Box, Workspace: m.Workspace}
	if variables.Has(m.Address()) {
		m.URLTemplate = m.Address()
		public, err := address(set, m.URLTemplate, true)
		if err != nil {
			return err
		}
		m.URL = public
	}

	var old Monitor
	if m.ID == 0 {
		res, err := tx.Exec(`INSERT INTO monitors(workspace_id,name,url,method,every,timeout,expect,keyword,redirects,threshold,cert_days,created)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, m.Workspace, m.Name, m.URL, m.Method, m.Every, m.Timeout, m.Expect, m.Keyword, m.Redirects, m.Threshold, m.CertDays, r.now())
		if err != nil {
			return err
		}
		m.ID, _ = res.LastInsertId()
		m.Revision = 1
	} else {
		var err error
		old, err = r.load(ctx, tx, m.ID, m.Workspace, true, false)
		if err != nil {
			return err
		}
		if old.origin() != m.origin() && m.HasBody && m.Body == "" && old.HasBody {
			if len(keep) > 0 {
				return errors.Join(ErrReenter, ErrReenterBody)
			}
			return ErrReenterBody
		}
		m.Paused = old.Paused
		m.Revision = old.Revision + 1
		if _, err := tx.Exec(`UPDATE monitors SET revision=revision+1,skip_aaaa='',name=?,url=?,method=?,every=?,timeout=?,expect=?,keyword=?,redirects=?,threshold=?,cert_days=?,
				domain=CASE WHEN ? THEN domain END WHERE id=?`, m.Name, m.URL, m.Method, m.Every, m.Timeout, m.Expect, m.Keyword,
			m.Redirects, m.Threshold, m.CertDays, old.Host() == m.Host(), m.ID); err != nil {
			return err
		}
		if old.origin() != m.origin() {
			tables := []string{"certificates"}
			if old.Host() != m.Host() {
				tables = append(tables, "dns", "refreshes")
			}
			for _, t := range tables {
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
	// Compare the actual payload without exposing a retained secret to the caller.
	next := *m
	if next.HasBody && next.Body == "" {
		next.Body = old.Body
	}
	if next.Body != old.Body {
		var sealed []byte
		if next.Body != "" {
			sealed = r.Box.Seal("body", strconv.FormatInt(m.ID, 10), []byte(next.Body))
		}
		if _, err := tx.Exec("UPDATE monitors SET request_body=? WHERE id=?", sealed, m.ID); err != nil {
			return err
		}
	}
	m.HasBody = next.Body != ""
	if _, err := resolve(set, next, owner); err != nil {
		return err
	}
	if err := set.Bind("monitor", m.ID); err != nil {
		return err
	}
	if _, err := tx.Exec("DELETE FROM monitor_addresses WHERE monitor_id=?", m.ID); err != nil {
		return err
	}
	if m.URLTemplate != "" {
		if _, err := tx.Exec("INSERT INTO monitor_addresses VALUES(?,?)", m.ID, m.URLTemplate); err != nil {
			return err
		}
	}
	if old.ID != 0 && (!old.SameTarget(next) || old.URLTemplate != next.URLTemplate) {
		return EndOutage(tx, m.ID, r.now())
	}
	return nil
}

// EndOutage closes an ongoing outage without a recovery alert.
func EndOutage(tx *sql.Tx, id, now int64) error {
	_, err := tx.Exec("UPDATE outages SET ended=?,by_pause=1 WHERE monitor_id=? AND ended IS NULL", now, id)
	return err
}

// load reads one monitor and its request settings in a single transaction.
// Active checks are internal. All user requests require a workspace match.
func (r *Repo) load(ctx context.Context, tx *sql.Tx, id, workspace int64, secrets, active bool) (Monitor, error) {
	var m Monitor
	var sealed []byte
	err := tx.QueryRowContext(ctx, `SELECT id,workspace_id,name,url,coalesce((SELECT template FROM monitor_addresses WHERE monitor_id=monitors.id),''),method,every,timeout,expect,keyword,redirects,threshold,cert_days,
        coalesce(domain,''),paused IS NOT NULL,revision,skip_aaaa,EXISTS(SELECT 1 FROM variable_refs WHERE kind='monitor' AND item=monitors.id),request_body IS NOT NULL,CASE WHEN ?1 THEN request_body END
        FROM monitors WHERE id=?2 AND deleted IS NULL AND
        (CASE WHEN ?3 THEN paused IS NULL ELSE workspace_id=?4 END)`, secrets, id, active, workspace).Scan(
		&m.ID, &m.Workspace, &m.Name, &m.URL, &m.URLTemplate, &m.Method, &m.Every, &m.Timeout, &m.Expect, &m.Keyword, &m.Redirects,
		&m.Threshold, &m.CertDays, &m.Domain, &m.Paused, &m.Revision, &m.SkipAAAA, &m.HasRefs, &m.HasBody, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return Monitor{}, ErrNotFound
	}
	if err != nil {
		return Monitor{}, err
	}
	if secrets && m.HasBody {
		body, err := r.Box.Open("body", strconv.FormatInt(id, 10), sealed)
		if err != nil {
			return Monitor{}, err
		}
		m.Body = string(body)
	}
	hs, err := tx.QueryContext(ctx, "SELECT name,CASE WHEN ? THEN value END FROM monitor_headers WHERE monitor_id=? ORDER BY name", secrets, id)
	if err != nil {
		return Monitor{}, err
	}
	defer hs.Close()
	for hs.Next() {
		var h Header
		var value []byte
		if err := hs.Scan(&h.Name, &value); err != nil {
			return Monitor{}, err
		}
		if secrets {
			plain, err := r.Box.Open("header", headerRow(id, h.Name), value)
			if err != nil {
				return Monitor{}, err
			}
			h.Value = string(plain)
		}
		m.Headers = append(m.Headers, h)
	}
	if err := hs.Err(); err != nil {
		return Monitor{}, err
	}
	if active {
		return m, nil // alerts use the current channel links at record time
	}
	cs, err := tx.QueryContext(ctx, "SELECT channel_id FROM monitor_channels WHERE monitor_id=? ORDER BY channel_id", id)
	if err != nil {
		return Monitor{}, err
	}
	defer cs.Close()
	for cs.Next() {
		var channel int64
		if err := cs.Scan(&channel); err != nil {
			return Monitor{}, err
		}
		m.Channels = append(m.Channels, channel)
	}
	return m, cs.Err()
}

func (r *Repo) Get(ctx context.Context, workspace, id int64, secrets bool) (Monitor, error) {
	tx, err := r.DB.R.BeginTx(ctx, nil)
	if err != nil {
		return Monitor{}, err
	}
	defer tx.Rollback()
	return r.load(ctx, tx, id, workspace, secrets, false)
}

// Summary omits headers, bodies and alert destinations.
type Summary struct {
	Monitor
	HasChannel bool
}

// List returns dashboard data for a workspace or one selected monitor.
func (r *Repo) List(ctx context.Context, workspace, id int64) ([]Summary, error) {
	query := `SELECT id,name,url,coalesce((SELECT template FROM monitor_addresses WHERE monitor_id=monitors.id),''),method,every,cert_days,coalesce(domain,''),paused IS NOT NULL,
        request_body IS NOT NULL,EXISTS(SELECT 1 FROM monitor_channels WHERE monitor_id=monitors.id)
        FROM monitors WHERE workspace_id=? AND deleted IS NULL`
	args := []any{workspace}
	if id != 0 {
		query += " AND id=?"
		args = append(args, id)
	} else {
		query += " ORDER BY name COLLATE NOCASE,id"
	}
	rows, err := r.DB.R.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Summary
	for rows.Next() {
		var m Summary
		m.Workspace = workspace
		if err := rows.Scan(&m.ID, &m.Name, &m.URL, &m.URLTemplate, &m.Method, &m.Every, &m.CertDays, &m.Domain, &m.Paused, &m.HasBody, &m.HasChannel); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Schedule only needs IDs and intervals. Zero selects all active monitors.
func (r *Repo) Schedule(ctx context.Context, id int64) (map[int64]int, error) {
	query := "SELECT id,every FROM monitors WHERE deleted IS NULL AND paused IS NULL"
	var args []any
	if id != 0 {
		query += " AND id=?"
		args = append(args, id)
	}
	rows, err := r.DB.R.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var key int64
		var every int
		if err := rows.Scan(&key, &every); err != nil {
			return nil, err
		}
		out[key] = every
	}
	return out, rows.Err()
}

// ActiveOne reads the address, body and headers from the same snapshot.
// An edit must never combine one revision's URL with another's secrets.
func (r *Repo) ActiveOne(ctx context.Context, id int64) (Monitor, error) {
	tx, err := r.DB.R.BeginTx(ctx, nil)
	if err != nil {
		return Monitor{}, err
	}
	defer tx.Rollback()
	m, err := r.load(ctx, tx, id, 0, true, true)
	if err != nil {
		return Monitor{}, err
	}
	if !m.HasRefs {
		return m, nil
	}
	return resolve(&variables.Set{Tx: tx, Box: r.Box, Workspace: m.Workspace}, m, false)
}

// Delete removes settings, secrets and measurements. The name, incidents and
// alerts remain.
func (r *Repo) Delete(ctx context.Context, workspace, id int64) error {
	return r.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := r.now()
		res, err := tx.Exec("UPDATE monitors SET deleted=?,skip_aaaa='',url='',keyword='',domain=NULL,request_body=NULL WHERE id=? AND workspace_id=? AND deleted IS NULL", now, id, workspace)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		if err := EndOutage(tx, id, now); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM variable_refs WHERE kind='monitor' AND item=?", id); err != nil {
			return err
		}
		for _, t := range []string{"monitor_addresses", "monitor_headers", "monitor_channels", "recent", "trend", "certificates", "dns", "refreshes"} {
			if _, err := tx.Exec("DELETE FROM "+t+" WHERE monitor_id=?", id); err != nil {
				return err
			}
		}
		return nil
	})
}
