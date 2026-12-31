package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"monitor/internal/auth"
)

func TestProxyAuth(t *testing.T) {
	a := newApp(t)
	c := a.client()
	request := func(method, path string) *http.Request {
		r := httptest.NewRequest(method, "https://m.example"+path, nil)
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("X-Forwarded-User", "owner")
		r.Header.Set("X-Forwarded-Email", "a@example.org")
		r.Header.Set("X-Forwarded-Preferred-Username", "Alice")
		return r
	}
	account := func() *http.Request { return request("GET", "/account") }
	a.Cfg.ProxyAuth = true
	has(t, c.do(account()), 303)
	if a.count("users") != 0 {
		t.Fatal("proxy blocked initial setup")
	}
	owner := a.user("owner", true)
	ws := a.workspace("Private", owner)
	path := fmt.Sprintf("/w/%d/monitors", ws)
	a.Cfg.ProxyAuth = false
	has(t, c.do(account()), 303)
	a.Cfg.ProxyAuth = true
	r := account()
	r.RemoteAddr = "192.0.2.2:1234"
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	r.Header.Del("X-Forwarded-User")
	has(t, c.do(r), 303)
	has(t, owner.do(r.Clone(ctx)), 200, "User owner")
	for _, key := range []string{"X-Forwarded-User", "X-Forwarded-Email", "X-Forwarded-Preferred-Username"} {
		r = account()
		r.Header.Add(key, "extra")
		has(t, c.do(r), 400)
		r = account()
		r.Header.Set(key, "first, second")
		has(t, c.do(r), 400)
	}
	if a.count("identities") != 0 {
		t.Fatal("disabled or invalid request created an identity")
	}
	w := c.do(account())
	has(t, w, 200, "Alice", "Sign out through")
	lacks(t, w, "/logout")
	has(t, c.get("/account"), 303)
	has(t, owner.do(request("GET", path)), 404)
	if a.count("sessions") != 1 || a.count("users WHERE admin=1") != 1 {
		t.Fatal("proxy created a session or administrator")
	}
	token, err := a.Auth.Invite(ctx, ws, auth.Viewer, "a@example.org")
	if err != nil {
		t.Fatal(err)
	}
	r = request("POST", "/invite/"+token)
	r.Header.Del("X-Forwarded-Email")
	has(t, c.do(r), 422)
	has(t, c.do(request("POST", "/invite/"+token)), 303)
	r = request("GET", path)
	r.Header.Set("X-Forwarded-Preferred-Username", "Updated")
	r.Header.Set("X-Forwarded-Email", "new@example.org")
	has(t, c.do(r), 200, "Updated")
	if a.count("users WHERE email='new@example.org'") != 1 || a.count("identities") != 1 {
		t.Fatal("profile change lost identity")
	}
	r.Header.Set("X-Forwarded-User", "another")
	has(t, c.do(r), 404)
}
