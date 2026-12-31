package monitors

import (
	"context"
	"database/sql"
	"encoding/json"
	"monitor/internal/variables"
	"net/url"
	"slices"
	"strings"
)

func (m Monitor) Address() string {
	if m.URLTemplate != "" {
		return m.URLTemplate
	}
	return m.URL
}

func address(s *variables.Set, text string, masked bool) (string, error) {
	if !variables.Has(text) {
		return text, nil
	}
	raw, err := s.Expand(text, 2000, func(v variables.Variable, prefix string) (string, error) {
		_, rest, scheme := strings.Cut(prefix, "://")
		if !scheme || !strings.ContainsAny(rest, "/?") {
			if v.Secret {
				return "", variables.Problem("Secrets can only be used in the path or query of an HTTPS address.")
			}
			return v.Value, nil
		}
		if v.Secret && masked {
			return "REDACTED", nil
		}
		if strings.Contains(rest, "?") {
			return url.QueryEscape(v.Value), nil
		}
		return url.PathEscape(v.Value), nil
	})
	if err != nil {
		return "", err
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" || !ValidPort(u.Port()) || (u.Scheme != "https" && u.Scheme != "http") || strings.ContainsAny(u.Host, "{}") {
		return "", variables.Problem("The address is invalid after variable substitution.")
	}
	return u.String(), nil
}

// resolve never writes expanded secrets to monitor settings or the dashboard.
func resolve(s *variables.Set, m Monitor, owner bool) (Monitor, error) {
	var err error
	m.URL, err = address(s, m.Address(), false)
	if err != nil {
		return Monitor{}, err
	}
	m.Headers = slices.Clone(m.Headers)
	jsonBody := false
	for i, h := range m.Headers {
		m.Headers[i].Value, err = s.Expand(h.Value, 8000, nil)
		if err != nil {
			return Monitor{}, err
		}
		if strings.EqualFold(h.Name, "Content-Type") && strings.Contains(strings.ToLower(m.Headers[i].Value), "json") {
			jsonBody = true
		}
	}
	if variables.Has(m.Body) {
		m.Body, err = s.Expand(m.Body, 16<<10, func(v variables.Variable, prefix string) (string, error) {
			if jsonBody {
				b, _ := json.Marshal(v.Value)
				return string(b[1 : len(b)-1]), nil
			}
			return v.Value, nil
		})
		if err != nil {
			return Monitor{}, err
		}
		if jsonBody && !json.Valid([]byte(m.Body)) {
			return Monitor{}, variables.Problem("Enter valid JSON with variables inside quoted strings.")
		}
	}
	if len(s.Used) > 0 {
		if len(Validate(&m)) > 0 {
			return Monitor{}, variables.Problem("The expanded address, headers or body are invalid.")
		}
		u, _ := url.Parse(m.URL)
		if err := s.Authorize(u, "", owner); err != nil {
			return Monitor{}, err
		}
		m.SecretRules = s.Secrets
		for _, v := range s.Used {
			if v.Secret && v.Value != "" {
				m.SecretValues = append(m.SecretValues, v.Value)
			}
		}
	}
	return m, nil
}

// Rebind updates dependent settings atomically with a variable rename or rotation.
func (r *Repo) Rebind(ctx context.Context, tx *sql.Tx, ws, id int64, old, name string) (Monitor, error) {
	m, err := r.load(ctx, tx, id, ws, true, false)
	if err != nil {
		return m, err
	}
	previousOrigin := m.origin()
	rename := strings.NewReplacer(variables.Ref(old), variables.Ref(name))
	m.URL = rename.Replace(m.Address())
	m.URLTemplate = ""
	for i := range m.Headers {
		m.Headers[i].Value = rename.Replace(m.Headers[i].Value)
	}
	m.Body = rename.Replace(m.Body)
	// A public host variable must not redirect stored inline credentials.
	next := m
	next.URL, err = address(&variables.Set{Tx: tx, Box: r.Box, Workspace: ws}, m.URL, true)
	if err != nil {
		return m, err
	}
	if previousOrigin != next.origin() {
		if m.Body != "" && !variables.Has(m.Body) {
			return m, ErrReenterBody
		}
		for _, h := range m.Headers {
			if !variables.Has(h.Value) {
				return m, ErrReenter
			}
		}
	}
	err = r.saveTx(ctx, tx, &m, nil, true)
	return m, err
}
