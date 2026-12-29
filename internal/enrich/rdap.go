package enrich

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"monitor/internal/probe"
	"monitor/internal/store"
)

const (
	bootstrapURL = "https://data.iana.org/rdap/dns.json"
	noRDAP       = "Registry does not publish RDAP"
	maxReply     = 1 << 20
)

// SafeClient returns an HTTP client for servers named by others: HTTPS only,
// and no private addresses, also after redirects.
func SafeClient() *http.Client {
	var policy probe.Policy
	d := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, addr string, _ syscall.RawConn) error {
		a, err := netip.ParseAddrPort(addr)
		if err != nil || !policy.Permit(a.Addr()) {
			return errors.New("address is not allowed")
		}
		return nil
	}}
	t := &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: d.DialContext, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second}
	if u, _ := http.ProxyFromEnvironment(&http.Request{URL: &url.URL{Scheme: "https", Host: "data.iana.org"}}); u != nil {
		t.DialContext = nil // the proxy is chosen by the operator and may be internal
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: t, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 5 {
			return errors.New("redirect refused")
		}
		if a, err := netip.ParseAddr(r.URL.Hostname()); err == nil && !policy.Permit(a) {
			return errors.New("redirect refused")
		}
		return nil
	}}
}

// Domain is what a registry publishes about a domain. Zero times are unknown.
type Domain struct {
	Name, Registrar           string
	Created, Updated, Expires int64
	Statuses, Nameservers     []string
	Checked                   int64 // 0 when never successful
	Error                     string
}

var errNoDomain = errors.New("not registered")

func (e *Enricher) get(ctx context.Context, address string, v any) error {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" {
		return errors.New("server does not use HTTPS")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "monitor/1")
	c := e.Client
	if c == nil {
		c = SafeClient()
	}
	resp, err := c.Do(req)
	if err != nil {
		return errors.New("registry could not be reached")
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 200:
	case 400, 404, 422:
		return errNoDomain
	default:
		return fmt.Errorf("registry answered with status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	if err != nil || len(b) > maxReply {
		return errors.New("registry sent an incomplete or oversized answer")
	}
	if json.Unmarshal(b, v) != nil {
		return errors.New("registry sent an unreadable answer")
	}
	return nil
}

type servers struct {
	At  int64
	TLD map[string]string
}

// server returns the RDAP address for a top-level domain, or "".
func (e *Enricher) server(ctx context.Context, tld string) (string, error) {
	var s servers
	var b []byte
	err := e.DB.R.QueryRowContext(ctx, "SELECT v FROM meta WHERE k='rdap'").Scan(&b)
	if err != nil && err != sql.ErrNoRows {
		return "", err
	}
	known := err == nil && json.Unmarshal(b, &s) == nil
	if now := e.now(); !known || now-s.At > 7*86400 {
		var list struct{ Services [][][]string }
		address := e.BootstrapURL
		if address == "" {
			address = bootstrapURL
		}
		err := e.get(ctx, address, &list)
		if err != nil && !known {
			return "", errors.New("the list of registries could not be loaded")
		}
		if err == nil {
			s = servers{now, map[string]string{}}
			for _, svc := range list.Services {
				if len(svc) != 2 {
					continue
				}
				for _, u := range svc[1] {
					if strings.HasPrefix(u, "https://") {
						for _, t := range svc[0] {
							s.TLD[strings.ToLower(t)] = strings.TrimSuffix(u, "/")
						}
						break
					}
				}
			}
			b, _ = json.Marshal(s)
			if _, err := e.DB.W.ExecContext(ctx, "INSERT OR REPLACE INTO meta VALUES('rdap',?)", b); err != nil {
				return "", err
			}
		}
	}
	return s.TLD[tld], nil
}

func (e *Enricher) refreshDomains(ctx context.Context) error {
	list, err := e.due(ctx, "domain", "LEFT JOIN domains d ON d.name=m.domain", "d.name IS NULL OR d.next_at<=?")
	if err != nil {
		return err
	}
	for _, m := range list {
		if ctx.Err() != nil {
			return nil
		}
		name, err := e.lookup(ctx, m.Host(), m.Domain, m.Manual)
		if err != nil {
			return err
		}
		if _, err := e.DB.W.ExecContext(ctx, "UPDATE monitors SET domain=? WHERE id=? AND url=? AND deleted IS NULL AND paused IS NULL", name, m.ID, m.URL); err != nil {
			return err
		}
		if err := e.finish(ctx, m, "domain"); err != nil {
			return err
		}
	}
	_, err = e.DB.W.ExecContext(ctx, "DELETE FROM domains WHERE name NOT IN (SELECT domain FROM monitors WHERE domain IS NOT NULL)")
	return err
}

// lookup finds the registered domain of host, stores what the registry says
// about it and returns the name it was stored under. Problems are stored too,
// so only database errors are returned.
func (e *Enricher) lookup(ctx context.Context, host, known string, force bool) (string, error) {
	now := e.now()
	labels := strings.Split(host, ".")
	var names []string // from the full name to the one below the top level
	for i := 0; i < len(labels)-1; i++ {
		names = append(names, strings.Join(labels[i:], "."))
	}
	names = names[max(0, len(names)-5):] // no registry sells names deeper than this
	for _, n := range names {            // another monitor may have asked already
		var fresh bool
		err := e.DB.R.QueryRowContext(ctx, "SELECT checked IS NOT NULL AND next_at>? FROM domains WHERE name=?", now, n).Scan(&fresh)
		if err != nil && err != sql.ErrNoRows {
			return "", err
		}
		if fresh && !force {
			return n, nil
		}
		if err == nil && known == n {
			var found bool
			if err := e.DB.R.QueryRowContext(ctx, "SELECT checked IS NOT NULL FROM domains WHERE name=?", n).Scan(&found); err != nil {
				return "", err
			}
			if found {
				names = []string{n}
				break
			}
		}
	}

	tld := labels[len(labels)-1]
	base, err := e.server(ctx, tld)
	if err == nil && base == "" {
		// If a registry disappears from the bootstrap list, keep the old
		// details linked so they can be shown as stale.
		if known != "" && known != tld {
			res, err := e.DB.W.ExecContext(ctx, "UPDATE domains SET next_at=?,error=? WHERE name=? AND checked IS NOT NULL", now+7*86400, noRDAP, known)
			if err != nil {
				return "", err
			}
			if n, _ := res.RowsAffected(); n > 0 {
				return known, nil
			}
		}
		_, err := e.DB.W.ExecContext(ctx, "INSERT OR REPLACE INTO domains(name,next_at,error) VALUES(?,?,?)", tld, now+7*86400, noRDAP)
		return tld, err
	}
	if err == nil {
		for _, n := range names {
			var d Domain
			if d, err = e.query(ctx, base, n); err == nil {
				_, err := e.DB.W.ExecContext(ctx, `INSERT OR REPLACE INTO domains(name,registrar,created,updated,expires,statuses,nameservers,checked,next_at)
					VALUES(?,?,nullif(?,0),nullif(?,0),nullif(?,0),?,?,?,?)`, n, d.Registrar, d.Created, d.Updated, d.Expires,
					strings.Join(d.Statuses, "\n"), strings.Join(d.Nameservers, "\n"), now, now+86400)
				return n, err
			}
			if err != errNoDomain {
				break
			}
		}
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	// Keep earlier details and try again after 1, 2, 4 ... 24 hours.
	name := names[0]
	msg := err.Error()
	msg = strings.ToUpper(msg[:1]) + msg[1:]
	if err == errNoDomain {
		msg = "Registry does not know this domain"
	}
	_, err = e.DB.W.ExecContext(ctx, `INSERT INTO domains(name,next_at,fails,error) VALUES(?1,?2+3600,1,?3)
		ON CONFLICT DO UPDATE SET next_at=?2+3600*min(1<<min(fails,5),24),fails=fails+1,error=?3`, name, now, msg)
	return name, err
}

func (e *Enricher) query(ctx context.Context, base, name string) (Domain, error) {
	var r struct {
		ObjectClassName string
		Status          []string
		Events          []struct{ EventAction, EventDate string }
		Nameservers     []struct{ LdhName string }
		Entities        []struct {
			Roles      []string
			VcardArray []json.RawMessage
		}
	}
	if err := e.get(ctx, base+"/domain/"+url.PathEscape(name), &r); err != nil {
		return Domain{}, err
	}
	if r.ObjectClassName != "domain" {
		return Domain{}, errors.New("registry sent an unreadable answer")
	}
	d := Domain{Name: name}
	for _, ev := range r.Events {
		t, err := time.Parse(time.RFC3339, ev.EventDate)
		if err != nil {
			continue
		}
		switch strings.ToLower(ev.EventAction) {
		case "registration":
			d.Created = t.Unix()
		case "last changed":
			d.Updated = t.Unix()
		case "expiration":
			d.Expires = t.Unix()
		}
	}
	for i, s := range r.Status {
		if i < 20 {
			d.Statuses = append(d.Statuses, line(s))
		}
	}
	for i, n := range r.Nameservers {
		if i < 20 && n.LdhName != "" {
			d.Nameservers = append(d.Nameservers, line(strings.ToLower(strings.TrimSuffix(n.LdhName, "."))))
		}
	}
	for _, en := range r.Entities {
		for _, role := range en.Roles {
			if strings.EqualFold(role, "registrar") && len(en.VcardArray) == 2 && d.Registrar == "" {
				d.Registrar = fullName(en.VcardArray[1])
			}
		}
	}
	return d, nil
}

// fullName reads the "fn" property of a jCard.
func fullName(card json.RawMessage) string {
	var props [][]json.RawMessage
	if json.Unmarshal(card, &props) != nil {
		return ""
	}
	for _, p := range props {
		var key, val string
		if len(p) >= 4 && json.Unmarshal(p[0], &key) == nil && key == "fn" && json.Unmarshal(p[3], &val) == nil {
			return line(val)
		}
	}
	return ""
}

// LoadDomain returns nil when the domain has not been looked up yet.
func LoadDomain(ctx context.Context, db *store.DB, name string) (*Domain, error) {
	d := Domain{Name: name}
	var st, ns string
	err := db.R.QueryRowContext(ctx, "SELECT registrar,coalesce(created,0),coalesce(updated,0),coalesce(expires,0),statuses,nameservers,coalesce(checked,0),error FROM domains WHERE name=?", name).
		Scan(&d.Registrar, &d.Created, &d.Updated, &d.Expires, &st, &ns, &d.Checked, &d.Error)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if st != "" {
		d.Statuses = strings.Split(st, "\n")
	}
	if ns != "" {
		d.Nameservers = strings.Split(ns, "\n")
	}
	return &d, err
}
