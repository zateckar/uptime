package auth

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"monitor/internal/config"
)

var (
	ErrFlow       = errors.New("This sign-in is no longer valid. Start again.")
	ErrNotAllowed = errors.New("Your account is not allowed to use this app. Ask the administrator for access.")
	ErrNeedInvite = errors.New("You need an invitation to use this app. Ask an owner for a link, open it, and sign in from there.")
	ErrNoSetup    = errors.New("Create the first account before using single sign-on. The setup link is in the app's log.")
)

const (
	flowLife  = 10 * time.Minute
	keysLife  = time.Hour
	maxAnswer = 1 << 20
)

// Provider talks to the OpenID provider. It loads the provider's details on
// first use, so the app starts even when the provider is unreachable.
type Provider struct {
	cfg      config.OIDC
	redirect string
	client   *http.Client
	now      func() time.Time

	mu      sync.Mutex
	doc     *discovery
	docAt   time.Time
	keys    []jwk
	keysAt  time.Time
	triedAt time.Time
}

type discovery struct {
	Issuer   string   `json:"issuer"`
	Auth     string   `json:"authorization_endpoint"`
	Token    string   `json:"token_endpoint"`
	Keys     string   `json:"jwks_uri"`
	AuthKind []string `json:"token_endpoint_auth_methods_supported"`
}

func NewProvider(c config.OIDC, redirectURL string, client *http.Client, now func() time.Time) *Provider {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	own := *client // a copy, because redirects are never followed
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if now == nil {
		now = time.Now
	}
	return &Provider{cfg: c, redirect: redirectURL, client: &own, now: now}
}

func (p *Provider) do(req *http.Request, v any) error {
	req.Header.Set("Accept", "application/json")
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("the sign-in provider could not be reached: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer+1))
	if err != nil || len(b) > maxAnswer {
		return errors.New("the sign-in provider sent an incomplete or oversized answer")
	}
	if resp.StatusCode != 200 {
		var e struct{ Error string }
		json.Unmarshal(b, &e)
		return fmt.Errorf("the sign-in provider answered with status %d %.100q", resp.StatusCode, e.Error)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return errors.New("the sign-in provider sent an unreadable answer")
	}
	return nil
}

func (p *Provider) get(ctx context.Context, address string, v any) error {
	req, err := http.NewRequestWithContext(ctx, "GET", address, nil)
	if err != nil {
		return err
	}
	return p.do(req, v)
}

// load returns the discovery document. The caller holds p.mu.
func (p *Provider) load(ctx context.Context) (*discovery, error) {
	if p.doc != nil && p.now().Sub(p.docAt) < keysLife {
		return p.doc, nil
	}
	var d discovery
	if err := p.get(ctx, strings.TrimRight(p.cfg.Issuer, "/")+"/.well-known/openid-configuration", &d); err != nil {
		if p.doc != nil {
			return p.doc, nil // keep working with the last known details
		}
		return nil, err
	}
	if d.Issuer != p.cfg.Issuer {
		return nil, fmt.Errorf("the sign-in provider calls itself %.200q, but MONITOR_OIDC_ISSUER is %q", d.Issuer, p.cfg.Issuer)
	}
	for _, e := range []string{d.Auth, d.Token, d.Keys} {
		u, err := url.Parse(e)
		if err != nil || u.Host == "" || u.Scheme != "https" && !(u.Scheme == "http" && config.IsLoopback(u.Hostname())) {
			return nil, fmt.Errorf("the sign-in provider lists an address without HTTPS: %.200q", e)
		}
	}
	p.doc, p.docAt = &d, p.now()
	return p.doc, nil
}

// keysFor returns the signing keys. An unknown key ID causes a new download,
// at most once a minute.
func (p *Provider) keysFor(ctx context.Context) func(string) ([]jwk, error) {
	return func(kid string) ([]jwk, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		d, err := p.load(ctx)
		if err != nil {
			return nil, err
		}
		now := p.now()
		known := kid == "" && len(p.keys) > 0 || slices.ContainsFunc(p.keys, func(k jwk) bool { return k.Kid == kid })
		if known && now.Sub(p.keysAt) < keysLife || now.Sub(p.triedAt) < time.Minute {
			return p.keys, nil
		}
		p.triedAt = now
		var set struct{ Keys []jwk }
		if err := p.get(ctx, d.Keys, &set); err != nil {
			if known {
				return p.keys, nil
			}
			return nil, err
		}
		p.keys, p.keysAt = set.Keys, now
		return p.keys, nil
	}
}

func (p *Provider) authURL(ctx context.Context, state, nonce, verifier string) (string, error) {
	p.mu.Lock()
	d, err := p.load(ctx)
	p.mu.Unlock()
	if err != nil {
		return "", err
	}
	u, err := url.Parse(d.Auth)
	if err != nil {
		return "", err
	}
	challenge := sha256.Sum256([]byte(verifier))
	q := u.Query()
	for k, v := range map[string]string{
		"response_type": "code", "client_id": p.cfg.ClientID, "redirect_uri": p.redirect, "scope": "openid email profile",
		"state": state, "nonce": nonce, "code_challenge_method": "S256", "code_challenge": base64.RawURLEncoding.EncodeToString(challenge[:]),
	} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func (p *Provider) exchange(ctx context.Context, code, verifier, nonce string) (Claims, error) {
	p.mu.Lock()
	d, err := p.load(ctx)
	p.mu.Unlock()
	if err != nil {
		return Claims{}, err
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {p.redirect}, "code_verifier": {verifier}}
	basic := p.cfg.ClientSecret != "" && (len(d.AuthKind) == 0 || slices.Contains(d.AuthKind, "client_secret_basic"))
	if !basic {
		form.Set("client_id", p.cfg.ClientID)
		if p.cfg.ClientSecret != "" {
			form.Set("client_secret", p.cfg.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", d.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return Claims{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	var t struct {
		IDToken string `json:"id_token"`
	}
	if err := p.do(req, &t); err != nil {
		return Claims{}, err
	}
	c, err := parseToken(t.IDToken, p.keysFor(ctx))
	if err != nil {
		return Claims{}, err
	}
	return c, c.validate(p.cfg.Issuer, p.cfg.ClientID, nonce, p.now())
}

// Allowed applies the allowlists. Without lists everyone passes, but new people
// then need an invitation; with several lists, a match in any one is enough.
func (p *Provider) Allowed(c Claims) bool {
	l := p.cfg
	if !l.Restricted() {
		return true
	}
	fold := func(list []string, v string) bool {
		return v != "" && slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, v) })
	}
	if slices.Contains(l.Subjects, c.Subject) {
		return true
	}
	if c.EmailVerified {
		at := strings.LastIndex(c.Email, "@")
		if fold(l.Emails, c.Email) || at >= 0 && fold(l.Domains, c.Email[at+1:]) {
			return true
		}
	}
	return slices.ContainsFunc(c.Groups, func(g string) bool { return slices.Contains(l.Groups, g) })
}

// StartOIDC begins a sign-in. State goes into a cookie as well as the address.
func (a *Auth) StartOIDC(ctx context.Context, p *Provider, invite string) (address, state string, err error) {
	state, hash := NewToken()
	nonce, _ := NewToken()
	verifier, _ := NewToken()
	if address, err = p.authURL(ctx, state, nonce, verifier); err != nil {
		return "", "", err
	}
	return address, state, a.DB.Tx(ctx, func(tx *sql.Tx) error {
		// Anyone can start a sign-in, so unfinished ones are limited.
		if _, err := tx.Exec("DELETE FROM oidc_flows WHERE expires<=? OR state IN (SELECT state FROM oidc_flows ORDER BY expires DESC LIMIT -1 OFFSET 5000)", a.now().Unix()); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO oidc_flows VALUES(?,?,?,?,?)", hash, nonce, verifier, invite, a.now().Add(flowLife).Unix())
		return err
	})
}

// FinishOIDC completes a sign-in. State must equal the value in the browser's
// cookie. If the sign-in began from an invitation that cannot be accepted,
// the user is still signed in and inviteErr says why.
func (a *Auth) FinishOIDC(ctx context.Context, p *Provider, state, cookie, code string) (user, workspace int64, inviteErr, err error) {
	if state == "" || state != cookie {
		return 0, 0, nil, ErrFlow
	}
	var nonce, verifier, invite string
	err = a.DB.W.QueryRowContext(ctx, "DELETE FROM oidc_flows WHERE state=? AND expires>? RETURNING nonce,verifier,coalesce(invite,'')", HashToken(state), a.now().Unix()).
		Scan(&nonce, &verifier, &invite)
	if errors.Is(err, sql.ErrNoRows) || err == nil && code == "" {
		return 0, 0, nil, ErrFlow
	}
	if err != nil {
		return 0, 0, nil, err
	}
	c, err := p.exchange(ctx, code, verifier, nonce)
	if err != nil {
		return 0, 0, nil, err
	}
	if !p.Allowed(c) {
		return 0, 0, nil, ErrNotAllowed
	}
	err = a.DB.Tx(ctx, func(tx *sql.Tx) error {
		var ready bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM users)").Scan(&ready); err != nil {
			return err
		}
		if !ready { // otherwise the first visitor would block the setup link
			return ErrNoSetup
		}
		email := ""
		if c.EmailVerified {
			email = c.Email
		}
		err := tx.QueryRow("SELECT user_id FROM identities WHERE issuer=? AND subject=?", c.Issuer, c.Subject).Scan(&user)
		stranger := errors.Is(err, sql.ErrNoRows) && !p.cfg.Restricted()
		if stranger && invite == "" { // anyone can have an account at a public provider
			return ErrNeedInvite
		}
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// The email never links accounts: another person may hold it.
			name := firstOf(c.Name, c.PreferredUsername, c.Email, "User")
			if len(name) > 100 {
				name = strings.ToValidUTF8(name[:100], "")
			}
			r, err := tx.Exec("INSERT INTO users(name,email,created) VALUES(?,?,?)", name, email, a.now().Unix())
			if err != nil {
				return err
			}
			user, _ = r.LastInsertId()
			if _, err := tx.Exec("INSERT INTO identities VALUES(?,?,?)", c.Issuer, c.Subject, user); err != nil {
				return err
			}
		case err != nil:
			return err
		default:
			if _, err := tx.Exec("UPDATE users SET email=? WHERE id=?", email, user); err != nil {
				return err
			}
		}
		if invite != "" {
			workspace, inviteErr = a.AcceptInvite(tx, invite, user, email)
			if inviteErr != nil && !errors.Is(inviteErr, ErrInvite) {
				return inviteErr
			}
			if inviteErr != nil && stranger {
				return ErrNeedInvite // undoes the new account
			}
		}
		return nil
	})
	return user, workspace, inviteErr, err
}

func firstOf(ss ...string) string {
	for _, s := range ss {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}
