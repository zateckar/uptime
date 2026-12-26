package auth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"monitor/internal/config"
)

var b64 = base64.RawURLEncoding.EncodeToString

var (
	rsaKey  = sync.OnceValue(func() *rsa.PrivateKey { k, _ := rsa.GenerateKey(rand.Reader, 2048); return k })
	weakKey = sync.OnceValue(func() *rsa.PrivateKey { k, _ := rsa.GenerateKey(rand.Reader, 1024); return k })
	ecKey   = sync.OnceValue(func() *ecdsa.PrivateKey { k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader); return k })
)

func rsaJWK(kid string, k *rsa.PrivateKey) map[string]string {
	return map[string]string{"kty": "RSA", "kid": kid, "n": b64(k.N.Bytes()), "e": "AQAB"}
}

func ecJWK(kid string) map[string]string {
	b, _ := ecKey().PublicKey.Bytes()
	return map[string]string{"kty": "EC", "crv": "P-256", "kid": kid, "x": b64(b[1:33]), "y": b64(b[33:])}
}

func sign(header map[string]any, claims map[string]any, key any) string {
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	d := sha256.Sum256([]byte(in))
	var sig []byte
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if header["alg"] == "PS256" {
			sig, _ = rsa.SignPSS(rand.Reader, k, crypto.SHA256, d[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			sig, _ = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
		}
	case *ecdsa.PrivateKey:
		r, s, _ := ecdsa.Sign(rand.Reader, k, d[:])
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case []byte:
		m := hmac.New(sha256.New, k)
		m.Write([]byte(in))
		sig = m.Sum(nil)
	}
	return in + "." + b64(sig)
}

// idp is a fake provider. Change its fields to make it misbehave.
type idp struct {
	*httptest.Server
	issuer, token string
	keys          []map[string]string
	keyLoads      int
	auth          url.Values // of the last sign-in
	form          url.Values // of the last exchange
	header        map[string]any
	claims        map[string]any
	key           any
}

func startIDP(t *testing.T, c *clock) (*idp, *Provider) {
	i := &idp{header: map[string]any{"alg": "RS256", "kid": "k1"}, key: rsaKey(), keys: []map[string]string{rsaJWK("k1", rsaKey()), ecJWK("e1")}}
	i.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{"issuer": i.issuer, "authorization_endpoint": i.URL + "/auth?tenant=1", "token_endpoint": i.token, "jwks_uri": i.URL + "/keys"})
		case "/keys":
			i.keyLoads++
			json.NewEncoder(w).Encode(map[string]any{"keys": i.keys})
		case "/token":
			r.ParseForm()
			i.form = r.PostForm
			json.NewEncoder(w).Encode(map[string]string{"id_token": sign(i.header, i.claims, i.key)})
		}
	}))
	t.Cleanup(i.Close)
	i.issuer, i.token = i.URL, i.URL+"/token"
	now := c.now().Unix()
	i.claims = map[string]any{"iss": i.URL, "sub": "s1", "aud": "app", "exp": now + 300, "iat": now, "email": "Eva@Example.com", "email_verified": true, "name": "Eva"}
	return i, NewProvider(config.OIDC{Issuer: i.URL, ClientID: "app", ClientSecret: "hush", Domains: []string{"example.com"}}, "https://m.example/oidc/callback", nil, c.now)
}

// begin starts a sign-in and puts its nonce into the next ID token.
func (i *idp) begin(t *testing.T, a *Auth, p *Provider, invite string) string {
	t.Helper()
	addr, state, err := a.StartOIDC(ctx, p, invite)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(addr)
	i.auth = u.Query()
	i.claims["nonce"] = i.auth.Get("nonce")
	return state
}

func TestOIDCSignIn(t *testing.T) {
	a, c, _ := setup(t)
	i, p := startIDP(t, c)
	if _, _, _, err := a.FinishOIDC(ctx, p, i.begin(t, a, p, ""), i.auth.Get("state"), "code"); err != ErrNoSetup {
		t.Fatalf("before setup: %v", err)
	}
	local := addUser(t, a, "eva")
	a.DB.W.Exec("UPDATE users SET email='eva@example.com'")

	state := i.begin(t, a, p, "")
	user, _, _, err := a.FinishOIDC(ctx, p, state, state, "code")
	if err != nil {
		t.Fatal(err)
	}
	if user == local {
		t.Error("linked to an existing user by email")
	}
	h := sha256.Sum256([]byte(i.form.Get("code_verifier")))
	if i.auth.Get("code_challenge") != b64(h[:]) || i.auth.Get("code_challenge_method") != "S256" || i.auth.Get("tenant") != "1" {
		t.Error("PKCE challenge does not match, or the address lost its query")
	}
	if ws, _ := a.Workspaces(ctx, user); len(ws) != 0 {
		t.Error("sign-in alone gave access to a workspace")
	}
	state = i.begin(t, a, p, "")
	if again, _, _, _ := a.FinishOIDC(ctx, p, state, state, "code"); again != user {
		t.Error("the second sign-in made another user")
	}
}

func TestOIDCState(t *testing.T) {
	a, c, _ := setup(t)
	addUser(t, a, "x")
	i, p := startIDP(t, c)
	s := i.begin(t, a, p, "")
	other := i.begin(t, a, p, "")
	for name, v := range map[string][2]string{"empty": {"", ""}, "other browser": {s, ""}, "another flow's cookie": {s, other}, "unknown": {"abc", "abc"}} {
		if _, _, _, err := a.FinishOIDC(ctx, p, v[0], v[1], "code"); err != ErrFlow {
			t.Errorf("%s: %v", name, err)
		}
	}
	a.FinishOIDC(ctx, p, other, other, "code")
	if _, _, _, err := a.FinishOIDC(ctx, p, other, other, "code"); err != ErrFlow {
		t.Errorf("reused: %v", err)
	}
	c.add(10 * time.Minute)
	if _, _, _, err := a.FinishOIDC(ctx, p, s, s, "code"); err != ErrFlow {
		t.Errorf("expired: %v", err)
	}
}

func TestTokenRejected(t *testing.T) {
	a, c, _ := setup(t)
	addUser(t, a, "x")
	now := c.now().Unix()
	pub := []byte(rsaJWK("k1", rsaKey())["n"])
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, change := range map[string]func(i *idp){
		"alg none":          func(i *idp) { i.header["alg"], i.key = "none", nil },
		"HS256 with n":      func(i *idp) { i.header["alg"], i.key = "HS256", pub },
		"wrong signature":   func(i *idp) { i.key = otherKey },
		"wrong issuer":      func(i *idp) { i.claims["iss"] = "https://evil.example" },
		"wrong audience":    func(i *idp) { i.claims["aud"] = "other" },
		"several audiences": func(i *idp) { i.claims["aud"] = []string{"app", "other"} },
		"wrong azp":         func(i *idp) { i.claims["azp"] = "other" },
		"wrong nonce":       func(i *idp) { i.claims["nonce"] = "x" },
		"no nonce":          func(i *idp) { delete(i.claims, "nonce") },
		"no subject":        func(i *idp) { delete(i.claims, "sub") },
		"expired":           func(i *idp) { i.claims["exp"] = now - 60 },
		"no expiry":         func(i *idp) { delete(i.claims, "exp") },
		"no issue time":     func(i *idp) { delete(i.claims, "iat") },
		"future":            func(i *idp) { i.claims["iat"] = now + 61 },
		"weak key":          func(i *idp) { i.key, i.keys = weakKey(), []map[string]string{rsaJWK("k1", weakKey())} },
		"key type mismatch": func(i *idp) { i.header["kid"] = "e1" },
		"critical header":   func(i *idp) { i.header["crit"] = []string{"x"} },
		"unknown key":       func(i *idp) { i.header["kid"] = "zzz" },
		"encryption key":    func(i *idp) { i.keys[0]["use"] = "enc" },
		"key for other alg": func(i *idp) { i.keys[0]["alg"] = "PS256" },
	} {
		i, p := startIDP(t, c)
		s := i.begin(t, a, p, "")
		change(i)
		if _, _, _, err := a.FinishOIDC(ctx, p, s, s, "code"); err == nil {
			t.Errorf("accepted: %s", name)
		} else if strings.Contains(err.Error(), "eyJ") {
			t.Errorf("%s: the error contains the token", name)
		}
	}
}

func TestTokenAccepted(t *testing.T) {
	a, c, _ := setup(t)
	addUser(t, a, "x")
	now := c.now().Unix()
	for name, change := range map[string]func(i *idp){
		"PS256":             func(i *idp) { i.header["alg"] = "PS256" },
		"ES256":             func(i *idp) { i.header = map[string]any{"alg": "ES256", "kid": "e1"}; i.key = ecKey() },
		"no key ID":         func(i *idp) { delete(i.header, "kid") },
		"audiences and azp": func(i *idp) { i.claims["aud"], i.claims["azp"] = []string{"x", "app"}, "app" },
		"clock difference":  func(i *idp) { i.claims["iat"], i.claims["exp"] = now+59, now-59 },
	} {
		i, p := startIDP(t, c)
		s := i.begin(t, a, p, "")
		change(i)
		if _, _, _, err := a.FinishOIDC(ctx, p, s, s, "code"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestKeyRotation(t *testing.T) {
	a, c, _ := setup(t)
	addUser(t, a, "x")
	i, p := startIDP(t, c)
	try := func() error {
		s := i.begin(t, a, p, "")
		_, _, _, err := a.FinishOIDC(ctx, p, s, s, "code")
		return err
	}
	if err := try(); err != nil || i.keyLoads != 1 {
		t.Fatal(err, i.keyLoads)
	}
	i.header["kid"] = "k2"
	i.keys = append(i.keys, rsaJWK("k2", rsaKey()))
	if try() == nil || i.keyLoads != 1 {
		t.Error("keys were loaded twice within a minute")
	}
	c.add(time.Minute)
	if err := try(); err != nil || i.keyLoads != 2 {
		t.Error(err, i.keyLoads)
	}
}

func TestDiscovery(t *testing.T) {
	a, c, _ := setup(t)
	for name, change := range map[string]func(i *idp){
		"another issuer": func(i *idp) { i.issuer = "https://evil.example" },
		"plain HTTP":     func(i *idp) { i.token = "http://idp.example/token" },
	} {
		i, p := startIDP(t, c)
		change(i)
		if _, _, err := a.StartOIDC(ctx, p, ""); err == nil {
			t.Errorf("accepted: %s", name)
		}
	}
}

func TestAllowlists(t *testing.T) {
	eva := Claims{Subject: "s1", Email: "Eva@Example.com", EmailVerified: true, Groups: []string{"ops"}}
	unverified := eva
	unverified.EmailVerified = false
	evil := eva
	evil.Email = "eva@evil-example.com"
	for _, x := range []struct {
		name string
		cfg  config.OIDC
		c    Claims
		want bool
	}{
		{"no lists", config.OIDC{}, unverified, true},
		{"subject", config.OIDC{Subjects: []string{"s1"}}, unverified, true},
		{"other subject", config.OIDC{Subjects: []string{"S1"}}, eva, false},
		{"email", config.OIDC{Emails: []string{"eva@example.com"}}, eva, true},
		{"unverified email", config.OIDC{Emails: []string{"eva@example.com"}}, unverified, false},
		{"domain", config.OIDC{Domains: []string{"example.com"}}, eva, true},
		{"unverified domain", config.OIDC{Domains: []string{"example.com"}}, unverified, false},
		{"similar domain", config.OIDC{Domains: []string{"example.com"}}, evil, false},
		{"any list", config.OIDC{Subjects: []string{"x"}, Groups: []string{"ops"}}, unverified, true},
		{"no match", config.OIDC{Groups: []string{"dev"}}, eva, false},
	} {
		if got := NewProvider(x.cfg, "", nil, nil).Allowed(x.c); got != x.want {
			t.Errorf("%s: %v", x.name, got)
		}
	}
	a, c, _ := setup(t)
	addUser(t, a, "x")
	i, _ := startIDP(t, c)
	p := NewProvider(config.OIDC{Issuer: i.URL, ClientID: "app", Groups: []string{"ops"}}, "", nil, c.now)
	s := i.begin(t, a, p, "")
	if _, _, _, err := a.FinishOIDC(ctx, p, s, s, "code"); err != ErrNotAllowed {
		t.Errorf("sign-in outside the list: %v", err)
	}
	i.claims["groups"] = "ops"
	s = i.begin(t, a, p, "")
	if _, _, _, err := a.FinishOIDC(ctx, p, s, s, "code"); err != nil || i.form.Get("client_id") != "app" {
		t.Error(err, i.form)
	}
}

func TestInviteThroughOIDC(t *testing.T) {
	a, c, _ := setup(t)
	ws := addWorkspace(t, a, addUser(t, a, "x"))
	i, p := startIDP(t, c)
	for email, ok := range map[string]bool{"eva@example.com": true, "adam@example.com": false} {
		token, err := a.Invite(ctx, ws, Editor, email)
		if err != nil {
			t.Fatal(err)
		}
		i.claims["sub"] = "for " + email
		s := i.begin(t, a, p, token)
		user, got, inviteErr, err := a.FinishOIDC(ctx, p, s, s, "code")
		r, _ := a.RoleIn(ctx, user, ws)
		if err != nil || user == 0 || ok != (inviteErr == nil) || ok != (r == Editor) || ok != (got == ws) {
			t.Errorf("%s: user %d, role %v, %v, %v", email, user, r, inviteErr, err)
		}
	}
}

func TestStrangersNeedInvitation(t *testing.T) {
	a, c, _ := setup(t)
	ws := addWorkspace(t, a, addUser(t, a, "x"))
	i, _ := startIDP(t, c)
	p := NewProvider(config.OIDC{Issuer: i.URL, ClientID: "app"}, "", nil, c.now)
	try := func(invite string) error {
		s := i.begin(t, a, p, invite)
		_, _, _, err := a.FinishOIDC(ctx, p, s, s, "code")
		return err
	}
	users := func() (n int) { a.DB.R.QueryRow("SELECT count(*) FROM users").Scan(&n); return }
	other, _ := a.Invite(ctx, ws, Viewer, "someone@else.example")
	if try("") != ErrNeedInvite || try("made-up") != ErrNeedInvite || try(other) != ErrNeedInvite || users() != 1 {
		t.Error("a stranger got an account")
	}
	token, _ := a.Invite(ctx, ws, Viewer, "")
	if err := try(token); err != nil || users() != 2 {
		t.Error("with an invitation:", err)
	}
	if err := try(""); err != nil {
		t.Error("the next sign-in:", err)
	}
}

func accept(a *Auth, token string, user int64, email string) error {
	return a.DB.Tx(ctx, func(tx *sql.Tx) error { _, err := a.AcceptInvite(tx, token, user, email); return err })
}

func TestInviteOnce(t *testing.T) {
	a, _, path := setup(t)
	owner := addUser(t, a, "owner")
	ws := addWorkspace(t, a, owner)
	token, _ := a.Invite(ctx, ws, Viewer, "")
	for range 2 { // looking does not use it up
		if i, err := a.PeekInvite(ctx, token); err != nil || i.WorkspaceName != "W" || i.Role != Viewer {
			t.Fatal(i, err)
		}
	}
	var users []int64
	for n := range 20 {
		users = append(users, addUser(t, a, string(rune('a'+n))))
	}
	var ok atomic.Int32
	var wg sync.WaitGroup
	for _, u := range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := accept(a, token, u, ""); err == nil {
				ok.Add(1)
			} else if !errors.Is(err, ErrInvite) {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if m, _ := a.Members(ctx, ws); ok.Load() != 1 || len(m) != 2 {
		t.Errorf("%d accepted, %d members", ok.Load(), len(m))
	}
	a.DB.W.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	if b, _ := os.ReadFile(path); bytes.Contains(b, []byte(token)) {
		t.Error("the token is stored")
	}

	token, _ = a.Invite(ctx, ws, Viewer, "")
	if err := accept(a, token, owner, ""); err != nil {
		t.Fatal(err)
	}
	if r, _ := a.RoleIn(ctx, owner, ws); r != Owner {
		t.Errorf("the owner became %v", r)
	}
}

func TestInviteLimits(t *testing.T) {
	a, c, _ := setup(t)
	u := addUser(t, a, "u")
	ws := addWorkspace(t, a, addUser(t, a, "owner"))
	bound, _ := a.Invite(ctx, ws, Viewer, "eva@example.com")
	if accept(a, bound, u, "") != ErrInvite || accept(a, bound, u, "adam@example.com") != ErrInvite {
		t.Error("accepted with another address")
	}
	if err := accept(a, bound, u, "EVA@example.com"); err != nil {
		t.Error("the refused attempts used it up, or case matters:", err)
	}
	one, _ := a.Invite(ctx, ws, Viewer, "")
	two, _ := a.Invite(ctx, ws, Viewer, "")
	c.add(72*time.Hour - time.Minute)
	if err := accept(a, one, u, ""); err != nil {
		t.Error("one minute early:", err)
	}
	c.add(time.Minute)
	if accept(a, two, u, "") != ErrInvite {
		t.Error("accepted after 72 hours")
	}
	three, _ := a.Invite(ctx, ws, Viewer, "")
	a.RevokeInvite(ctx, ws+1, HashToken(three))
	if _, err := a.PeekInvite(ctx, three); err != nil {
		t.Error("revoked from another workspace")
	}
	a.RevokeInvite(ctx, ws, HashToken(three))
	if _, err := a.PeekInvite(ctx, three); err != ErrInvite {
		t.Error("not revoked")
	}
}

func TestRevokeOnlyOwn(t *testing.T) {
	a, _, _ := setup(t)
	x, y := addUser(t, a, "x"), addUser(t, a, "y")
	token, _ := a.StartSession(ctx, x, "")
	a.Revoke(ctx, y, HashToken(token))
	if _, _, err := a.Session(ctx, token); err != nil {
		t.Error("another user ended the session")
	}
	a.Revoke(ctx, x, HashToken(token))
	if _, _, err := a.Session(ctx, token); err != ErrNoSession {
		t.Error("not ended")
	}
}
