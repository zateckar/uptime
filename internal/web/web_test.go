package web

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"monitor/internal/alert"
	"monitor/internal/auth"
	"monitor/internal/check"
	"monitor/internal/config"
	"monitor/internal/engine"
	"monitor/internal/enrich"
	"monitor/internal/monitors"
	"monitor/internal/probe"
	"monitor/internal/secret"
	"monitor/internal/store"
)

var ctx = context.Background()

const (
	t0 = 1_800_000_000
	pw = "correct horse battery"
)

type app struct {
	*Server
	t    testing.TB
	h    http.Handler
	path string
	now  int64
	send func(*http.Request) (*http.Response, error) // Slack and Telegram
}

func (a *app) RoundTrip(r *http.Request) (*http.Response, error) { return a.send(r) }

func newApp(t testing.TB) *app {
	t.Helper()
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	a := &app{t: t, path: filepath.Join(t.TempDir(), "x.db"), now: t0}
	db, err := store.Open(a.path, box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	clock := func() time.Time { return time.Unix(a.now, 0) }
	u, _ := url.Parse("https://m.example")
	repo, chs := &monitors.Repo{DB: db, Box: box, Now: clock}, &alert.Channels{DB: db, Box: box}
	a.send = func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	}
	a.Server = &Server{Cfg: config.Config{URL: u}, DB: db, Auth: &auth.Auth{DB: db, Box: box, Now: clock, Iterations: 1000}, Repo: repo, Channels: chs, Now: clock,
		Engine: &engine.Engine{DB: db, Repo: repo, Trends: &engine.Trends{DB: db}, Now: clock}, Enricher: &enrich.Enricher{DB: db, Now: clock},
		Outbox: &alert.Outbox{Channels: chs, Client: &http.Client{Transport: a}, Now: clock}}
	a.h = a.Handler()
	return a
}

// user creates an account and returns a client that is signed in.
func (a *app) user(login string, admin bool) *client {
	a.t.Helper()
	var id int64
	h, err := a.Auth.HashPassword(pw)
	if err != nil {
		a.t.Fatal(err)
	}
	if err := a.DB.Tx(ctx, func(tx *sql.Tx) (err error) {
		id, err = a.Auth.CreateLocal(tx, "User "+login, login, h, admin)
		return
	}); err != nil {
		a.t.Fatal(err)
	}
	c := a.client()
	c.id = id
	if r := c.post("/login", "login", login, "password", pw); r.Code != 303 {
		a.t.Fatalf("sign-in: %d", r.Code)
	}
	return c
}

func (a *app) workspace(name string, owner *client) int64 {
	a.t.Helper()
	var id int64
	if err := a.DB.Tx(ctx, func(tx *sql.Tx) (err error) { id, err = a.Auth.CreateWorkspace(tx, name, owner.id); return }); err != nil {
		a.t.Fatal(err)
	}
	return id
}

func (a *app) join(ws int64, c *client, r auth.Role) {
	a.exec("INSERT INTO memberships VALUES(?,?,?)", ws, c.id, r)
}

func (a *app) exec(q string, args ...any) {
	a.t.Helper()
	if _, err := a.DB.W.Exec(q, args...); err != nil {
		a.t.Fatal(err)
	}
}

func (a *app) count(q string, args ...any) (n int) {
	a.t.Helper()
	if err := a.DB.R.QueryRow("SELECT count(*) FROM "+q, args...).Scan(&n); err != nil {
		a.t.Fatal(err)
	}
	return
}

func (a *app) monitor(ws int64, name, address string, headers ...monitors.Header) monitors.Monitor {
	a.t.Helper()
	m := monitors.Defaults()
	m.Workspace, m.Name, m.URL, m.Headers = ws, name, address, headers
	if err := a.Repo.Save(ctx, &m, nil); err != nil {
		a.t.Fatal(err)
	}
	return m
}

func (a *app) record(m monitors.Monitor, code uint16) {
	a.t.Helper()
	if err := a.Engine.Record(ctx, m, probe.Result{Check: check.Check{At: a.now, Phases: [6]uint32{5, 10, 20, 100, 15, 0}, Code: code}}); err != nil {
		a.t.Fatal(err)
	}
	a.now += 60
}

type client struct {
	*app
	id  int64
	jar map[string]string
}

func (a *app) client() *client { return &client{app: a, jar: map[string]string{}} }

func (c *client) do(r *http.Request) *httptest.ResponseRecorder {
	for k, v := range c.jar {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	for _, k := range w.Result().Cookies() {
		if k.MaxAge < 0 {
			delete(c.jar, k.Name)
		} else {
			c.jar[k.Name] = k.Value
		}
	}
	return w
}

func (c *client) get(path string) *httptest.ResponseRecorder {
	return c.do(httptest.NewRequest("GET", "https://m.example"+path, nil))
}

func (c *client) post(path string, kv ...string) *httptest.ResponseRecorder {
	v := url.Values{}
	for i := 0; i < len(kv); i += 2 {
		v.Add(kv[i], kv[i+1])
	}
	r := httptest.NewRequest("POST", "https://m.example"+path, strings.NewReader(v.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return c.do(r)
}

func has(t *testing.T, w *httptest.ResponseRecorder, status int, parts ...string) {
	t.Helper()
	if w.Code != status {
		t.Errorf("status %d, want %d", w.Code, status)
	}
	for _, p := range parts {
		if !strings.Contains(w.Body.String(), p) {
			t.Errorf("page lacks %q:\n%.3000s", p, w.Body)
		}
	}
}

func lacks(t *testing.T, w *httptest.ResponseRecorder, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if strings.Contains(w.Body.String(), p) {
			t.Errorf("page contains %q", p)
		}
	}
}

/* Shell */

func TestSetupOnce(t *testing.T) {
	a := newApp(t)
	c := a.client()
	has(t, c.get("/login"), 200, "No account exists yet")
	token, _ := a.Auth.SetupToken(ctx)
	has(t, c.get("/setup?token=wrong"), 404)
	has(t, c.get("/setup?token="+token), 200, "Create the first account")
	form := []string{"token", token, "name", "Ada", "login", "ada", "workspace", "Shop", "password", "short"}
	has(t, c.post("/setup", form...), 422, "at least 12 characters", `value="Ada"`)
	form[9] = pw
	if w := c.post("/setup", form...); w.Code != 303 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	has(t, c.get("/setup?token="+token), 404)
	form[5] = "eve"
	has(t, a.client().post("/setup", form...), 404)
	if l := c.get("/").Header().Get("Location"); l != "/w/1/monitors" {
		t.Errorf("home leads to %q", l)
	}
	has(t, c.get("/w/1/monitors"), 200, "No monitors yet", "Shop", "Add monitor")
	if a.count("users WHERE admin=1") != 1 || a.count("users") != 1 {
		t.Error("users")
	}
}

func TestHeadersAndCookies(t *testing.T) {
	a := newApp(t)
	w := a.client().get("/login")
	want := "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
	for k, v := range map[string]string{"Content-Security-Policy": want, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin", "Cache-Control": "no-store",
		"Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin", "X-Frame-Options": "DENY", "X-Robots-Tag": "noindex, nofollow",
		"Strict-Transport-Security": "max-age=31536000"} {
		if g := w.Header().Get(k); g != v {
			t.Errorf("%s: %q", k, g)
		}
	}
	a.user("ada", false)
	cookie := func() string {
		w := a.client().post("/login", "login", "ada", "password", pw)
		return strings.Join(w.Header().Values("Set-Cookie"), "\n")
	}
	if g := cookie(); !regexp.MustCompile(`(?m)^__Host-session=[\w-]{43}; Path=/; Max-Age=\d+; HttpOnly; Secure; SameSite=Lax$`).MatchString(g) {
		t.Errorf("cookie %q", g)
	}
	a.Cfg.URL, _ = url.Parse("http://m.example:8080")
	if g := cookie(); !strings.HasPrefix(g, "session=") || strings.Contains(g, "Secure") {
		t.Errorf("cookie on localhost %q", g)
	}
}

func TestOtherHostNames(t *testing.T) {
	a := newApp(t)
	for host, code := range map[string]int{"m.example": 200, "M.EXAMPLE:443": 200, "203.0.113.5": 421, "evil.example": 421, "m.example.evil.example": 421, "": 421} {
		r := httptest.NewRequest("GET", "/login", nil)
		r.Host = host
		if w := a.client().do(r); w.Code != code {
			t.Errorf("host %q: %d, want %d", host, w.Code, code)
		}
	}
	r := httptest.NewRequest("GET", "/healthz", nil)
	r.Host, r.RemoteAddr = "127.0.0.1:8080", "127.0.0.1:5"
	has(t, a.client().do(r), 200, "ok")
}

func TestClientAddress(t *testing.T) {
	a := newApp(t)
	direct := httptest.NewRequest("GET", "/", nil)
	direct.RemoteAddr = "203.0.113.5:9"
	direct.Header.Set("X-Forwarded-For", "1.1.1.1")
	if got := a.clientIP(direct).String(); got != "203.0.113.5" {
		t.Fatalf("unexpected forwarded IP by default: %s", got)
	}
	a.Cfg.UseForwardedFor = true
	for _, x := range []struct{ peer, forwarded, ip, client string }{
		{"203.0.113.5:9", "", "203.0.113.5", "203.0.113.5"},
		{"172.31.0.2:9", "198.51.100.1", "198.51.100.1", "198.51.100.1"},
		{"172.31.0.2:9", "1.1.1.1, 198.51.100.1", "198.51.100.1", "198.51.100.1"}, // the first was made up
		{"172.31.0.2:9", "198.51.100.1, 10.9.0.1", "10.9.0.1", "10.9.0.1"},
		{"172.31.0.2:9", "198.51.100.1, junk", "172.31.0.2", "172.31.0.2"},
		{"172.31.0.2:9", "", "172.31.0.2", "172.31.0.2"},
		{"[::ffff:172.31.0.2]:9", "2001:db8:1:2:3::4", "2001:db8:1:2:3::4", "2001:db8:1::/48"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = x.peer
		if x.forwarded != "" {
			r.Header.Set("X-Forwarded-For", x.forwarded)
		}
		if ip, c := a.clientIP(r).String(), a.Server.client(r); ip != x.ip || c != x.client {
			t.Errorf("%+v: %s, %s", x, ip, c)
		}
	}
}

func TestAnonymousLimit(t *testing.T) {
	a := newApp(t)
	c := a.client()
	for i := range 61 {
		w := c.post("/invite/made-up", "login", "x")
		if (w.Code == 429) != (i == 60) {
			t.Fatalf("request %d: %d", i+1, w.Code)
		}
	}
	has(t, c.get("/login"), 200)
}

func TestCrossOriginPost(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	for site, code := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 303} {
		r := httptest.NewRequest("POST", "https://m.example/logout", nil)
		r.Header.Set("Sec-Fetch-Site", site)
		if w := c.do(r); w.Code != code {
			t.Errorf("%s: %d", site, w.Code)
		}
	}
}

func TestSignInAndOut(t *testing.T) {
	a := newApp(t)
	a.user("ada", false)
	c := a.client()
	has(t, c.post("/login", "login", "ada", "password", "wrong"), 422, "wrong", `value="ada"`)
	for next, want := range map[string]string{"/w/1/channels": "/w/1/channels", "//evil.example": "/", "https://evil.example": "/", `/\evil.example`: "/", "": "/"} {
		if l := a.client().post("/login", "login", "ada", "password", pw, "next", next).Header().Get("Location"); l != want {
			t.Errorf("next %q leads to %q", next, l)
		}
	}
	if l := c.get("/w/1/incidents?before=1").Header().Get("Location"); l != "/login?next=%2Fw%2F1%2Fincidents%3Fbefore%3D1" {
		t.Errorf("signed out: %q", l)
	}
	c.post("/login", "login", "ada", "password", pw)
	has(t, c.get("/"), 200, "Ask an owner for an invitation")
	old := c.jar["__Host-session"]
	c.post("/logout")
	c.jar["__Host-session"] = old
	if w := c.get("/account"); w.Code != 303 {
		t.Error("the session survived signing out")
	}
}

// fill fills a route pattern with real IDs.
func fill(pattern string, ws, monitor, channel, user int64) (method, p string) {
	method, p, _ = strings.Cut(pattern, " ")
	id := monitor
	if strings.Contains(p, "/channels/") {
		id = channel
	}
	return method, strings.NewReplacer("{ws}", fmt.Sprint(ws), "{id}", fmt.Sprint(id), "{user}", fmt.Sprint(user)).Replace(p)
}

func TestIsolationAndRoles(t *testing.T) {
	a := newApp(t)
	owner, stranger := a.user("owner", false), a.user("stranger", true)
	ws, other := a.workspace("A", owner), a.workspace("B", stranger)
	has(t, owner.post("/w/1/variables/new", "name", "TEST", "value", "sample"), 303)
	m := a.monitor(ws, "Private shop", "https://shop.example.com/")
	ch := alert.Channel{Workspace: ws, Kind: alert.Slack, Name: "Ops", Config: alert.Config{URL: "https://hooks.slack.com/services/x"}}
	a.Channels.Save(ctx, &ch)
	roles := map[auth.Role]*client{auth.Owner: owner}
	for _, r := range []auth.Role{auth.Viewer, auth.Editor} {
		roles[r] = a.user(r.String(), false)
		a.join(ws, roles[r], r)
	}
	before := a.count("memberships") + a.count("monitors WHERE deleted IS NULL") + a.count("channels WHERE deleted IS NULL")
	for _, rt := range a.workspaceRoutes() {
		method, p := fill(rt.pattern, ws, m.ID, ch.ID, owner.id)
		call := func(c *client, p string) *httptest.ResponseRecorder {
			if method == "GET" {
				return c.get(p)
			}
			return c.post(p, "role", "1", "name", "x")
		}
		w := call(stranger, p)
		has(t, w, 404)
		lacks(t, w, "Private shop", "Ops")
		// The stranger's own workspace must not open this one's items.
		if strings.Contains(rt.pattern, "{id}") || strings.Contains(rt.pattern, "{user}") {
			_, p := fill(rt.pattern, other, m.ID, ch.ID, owner.id)
			if w := call(stranger, p); w.Code != 404 {
				t.Errorf("%s through another workspace: %d", rt.pattern, w.Code)
			}
		}
		if w := call(a.client(), p); w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login") {
			t.Errorf("%s signed out: %d", rt.pattern, w.Code)
		}
		if rt.role > auth.Viewer {
			has(t, call(roles[rt.role-1], p), 403)
		}
		if method == "GET" {
			has(t, call(roles[rt.role], p), 200)
		}
	}
	if after := a.count("memberships") + a.count("monitors WHERE deleted IS NULL") + a.count("channels WHERE deleted IS NULL"); after != before {
		t.Error("a refused request changed something")
	}
	// Every page below /w/ must be registered through the table above.
	src, _ := os.ReadFile("server.go")
	if n := strings.Count(string(src), "/w/{ws}"); n != len(a.workspaceRoutes())+1 { // one mention in a comment
		t.Errorf("%d workspace routes in server.go, %d in the table", n-1, len(a.workspaceRoutes()))
	}
	viewer := roles[auth.Viewer]
	lacks(t, viewer.get(fmt.Sprintf("/w/%d/monitors", ws)), "Check now", "/edit", ">Members<")
	for _, p := range []string{"/admin/workspaces"} {
		has(t, viewer.get(p), 404)
		has(t, stranger.get(p), 200)
	}
}

/* Monitors */

func form(over ...string) []string {
	v := map[string]string{"name": "Shop", "url": "https://shop.example.com/", "method": "GET", "every": "60", "timeout": "10", "expect": "200-299",
		"threshold": "3", "redirects": "5", "cert_days": "14"}
	var extra []string
	for i := 0; i < len(over); i += 2 {
		if _, ok := v[over[i]]; ok {
			v[over[i]] = over[i+1]
		} else {
			extra = append(extra, over[i], over[i+1])
		}
	}
	for k, x := range v {
		extra = append(extra, k, x)
	}
	return extra
}

func TestLongMonitorTimeout(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", false)
	a.workspace("Shop", c)
	const path = "/w/1/monitors/"
	has(t, c.get(path+"new"), 200, `max="86399"`)
	for _, invalid := range []string{"0", "300", "301"} {
		has(t, c.post(path+"new", form("every", "300", "timeout", invalid)...), 422, `aria-invalid="true"`)
	}
	has(t, c.post(path+"new", form("every", "300", "timeout", "299")...), 303)
	has(t, c.get(path+"1/edit"), 200, `value="299"`)
	has(t, c.post(path+"1/edit", form("every", "86400", "timeout", "86399")...), 303)
	has(t, c.get(path+"1/edit"), 200, `value="86399"`)
}

func TestMonitorForm(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("A", c)
	base := fmt.Sprintf("/w/%d/monitors", ws)
	w := c.post(base+"/new", form("url", "ftp://x", "every", "abc", "hn", "Authorization", "hv", "typed-secret", "hs", "")...)
	has(t, w, 422, "Enter an address starting with", "Enter a number from 30 to 86400", `value="ftp://x"`, `value="abc"`, `aria-invalid="true"`, `value="Authorization"`)
	has(t, w, 422, `value="typed-secret"`)
	has(t, c.post(base+"/new", form("hn", "X-Key", "hv", "", "hs", "")...), 422, "Enter a value for X-Key.")

	w = c.post(base+"/new", form("hn", "Authorization", "hv", "s3cret-value", "hs", "")...)
	if l := w.Header().Get("Location"); w.Code != 303 || l != base+"/1" {
		t.Fatalf("%d %s", w.Code, l)
	}
	page := c.get(base + "/1/edit")
	has(t, page, 200, `value="Authorization"`, `value="s3cret-value"`)
	lacks(t, page, `name="hv" type="password"`)
	a.exec("PRAGMA wal_checkpoint(TRUNCATE)")
	if b, _ := os.ReadFile(a.path); bytes.Contains(b, []byte("s3cret-value")) {
		t.Error("the header value is stored in plain text")
	}

	value := func() string {
		m, _ := a.Repo.Get(ctx, ws, 1, true)
		return fmt.Sprint(m.Headers)
	}
	c.post(base+"/1/edit", form("name", "Renamed", "hn", "Authorization", "hv", "", "hs", "Authorization")...)
	if value() != "[{Authorization s3cret-value}]" {
		t.Errorf("kept header: %s", value())
	}
	has(t, c.post(base+"/1/edit", form("url", "https://evil.example/", "hn", "Authorization", "hv", "", "hs", "Authorization")...), 422, "Enter the header values again")
	c.post(base+"/1/edit", form("hn", "", "hv", "", "hs", "Authorization")...)
	if value() != "[]" {
		t.Errorf("removed header: %s", value())
	}
	if w := c.post(base+"/1/edit", form("channel", "99")...); w.Code != 404 {
		t.Errorf("unknown channel: %d", w.Code)
	}
	c.post(base + "/1/delete")
	has(t, c.get(base), 200, "Monitor deleted", "No monitors yet")
	has(t, c.get(base+"/1"), 404)
}

func TestMonitorRequestBody(t *testing.T) {
	a := newApp(t)
	c := a.user("editor", false)
	ws := a.workspace("Shop", c)
	const base = "/w/1/monitors"
	const edit = base + "/1/edit"
	const secret = "private-payload"
	has(t, c.get(base+"/new"), 200, "Request body", `<textarea name="body"`)
	for _, method := range []string{"GET", "HEAD"} {
		w := c.post(base+"/new", form("method", method, "body", secret)...)
		has(t, w, 422, "Remove the request body")
		lacks(t, w, secret)
	}
	has(t, c.post(base+"/new", form("method", "POST", "body", strings.Repeat("x", 16385))...), 422, "16 KiB")
	w := c.post(base+"/new", form("method", "POST", "name", "", "body", secret)...)
	has(t, w, 422, "Enter the request body again.")
	lacks(t, w, secret)
	has(t, c.post(base+"/new", form("method", "POST", "body", "  "+secret+"\r\n")...), 303)
	checkBody := func(want string) {
		t.Helper()
		m, err := a.Repo.ActiveOne(ctx, 1)
		if err != nil || m.Body != want || m.HasBody != (want != "") {
			t.Fatalf("incorrect body for check: %v", err)
		}
		public, err := a.Repo.Get(ctx, ws, 1, false)
		if err != nil || public.Body != "" || public.HasBody != m.HasBody {
			t.Fatal("body was not redacted correctly")
		}
	}
	checkBody("  " + secret + "\n")
	var sealed []byte
	if err := a.DB.R.QueryRow("SELECT request_body FROM monitors WHERE id=1").Scan(&sealed); err != nil || len(sealed) == 0 || bytes.Contains(sealed, []byte(secret)) {
		t.Fatal("body missing or unencrypted")
	}
	w = c.get(edit)
	has(t, w, 200, "Request body · Stored", "Remove stored body")
	lacks(t, w, secret)
	lacks(t, c.get(base), secret)
	has(t, c.post(edit, form("method", "POST", "name", "Renamed")...), 303)
	has(t, c.post(edit, form("method", "POST", "url", "https://other.example.com/")...), 422, "Enter the request body again or remove it.")
	has(t, c.post(edit, form()...), 422, "Remove the request body")
	has(t, c.post(edit, form("method", "PUT", "body", secret, "remove_body", "on")...), 422, "Either remove")
	checkBody("  " + secret + "\n")
	has(t, c.post(edit, form("method", "PUT", "body", "replacement")...), 303)
	checkBody("replacement")
	has(t, c.post(edit, form("remove_body", "on")...), 303)
	checkBody("")
	has(t, c.post(edit, form("method", "PATCH", "body", strings.Repeat("x", 16384))...), 303)
	has(t, c.post(base+"/1/delete"), 303)
	if a.count("monitors WHERE request_body IS NOT NULL") != 0 {
		t.Fatal("deleted monitor retained request body")
	}
}

func TestMonitorPage(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("A", c)
	names := []string{"Zulu ok", "Alpha paused", "Mike down", "Beta failing", "Cert soon", "<script>alert(1)</script>"}
	var ms []monitors.Monitor
	for _, n := range names {
		ms = append(ms, a.monitor(ws, n, "https://x.example.com/"))
	}
	for i, m := range ms {
		code := uint16(200)
		if i == 2 || i == 3 {
			code = check.Failed | 503
		}
		a.record(m, code)
	}
	a.record(ms[2], check.Failed|503)
	a.record(ms[2], check.Failed|503)
	a.Engine.Pause(ctx, ws, ms[1].ID, true)
	a.exec("INSERT INTO certificates VALUES(?,?,?,?,'CN=<b>x</b>','CN=CA','a.example','0f','TLS 1.3','AES',x'abcd','',0,?)", ms[4].ID, a.now, a.now-86400, a.now+9*86400+60, a.now)

	base := fmt.Sprintf("/w/%d/monitors", ws)
	w := c.get(base)
	has(t, w, 200, "<h1>Mike down</h1>", "Status 503, since", "6 monitors", "1 down", "1 failing", "&lt;script&gt;alert(1)", "No alert sent: no alert channel was selected", "Open, ")
	lacks(t, w, "<script>alert", "style=", "Last 30 checks, newest")
	pos := -1
	for _, n := range []string{"Mike down", "Beta failing", "Cert soon", "&lt;script&gt;", "Zulu ok", "Alpha paused"} {
		p := strings.Index(w.Body.String(), "<b>"+n)
		if p <= pos {
			t.Errorf("%s is out of order", n)
		}
		pos = p
	}
	has(t, c.get(fmt.Sprintf("%s/%d?r=7d&q=cert", base, ms[4].ID)), 200, "9 days left", "CN=&lt;b&gt;x&lt;/b&gt;", "ab:cd", "?q=cert&amp;r=30d", "Not looked up yet", "7 days</legend>")
	has(t, c.get(base+"?q=nothing"), 200, "No monitors match")
	has(t, c.get(fmt.Sprintf("%s/%d", base, ms[1].ID)), 200, "Paused", "Resume", "Not checked while paused")

	h := a.monitor(ws, "Plain", "http://192.0.2.1/")
	has(t, c.get(fmt.Sprintf("%s/%d", base, h.ID)), 200, "None, this monitor uses HTTP", "Not applicable", "No checks ran in the last 24 hours.", "Waiting for the first check", "<dd>–</dd>")
	c.post(fmt.Sprintf("%s/%d/pause", base, h.ID))
	has(t, c.get(fmt.Sprintf("%s/%d", base, h.ID)), 200, "Monitor paused", "Resume")
	w = c.post(fmt.Sprintf("%s/%d/check", base, h.ID))
	has(t, c.get(w.Header().Get("Location")), 200, "This monitor is paused")
}

func TestProbeLookupTiming(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("A", c)
	a.DNSCache = probe.NewDNSCache(5 * time.Minute)
	a.Repo.OnSave = a.DNSCache.Invalidate
	m := a.monitor(ws, "Shop", "https://site.example/")
	p := probe.Prober{Cache: a.DNSCache, Lookup: func(context.Context, string) ([]netip.Addr, error) {
		time.Sleep(3 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
	}, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, io.EOF }}
	p.Do(ctx, m)
	info := a.DNSCache.Latest(&m)
	if info.Duration < 3*time.Millisecond {
		t.Fatal(info)
	}
	path := fmt.Sprintf("/w/%d/monitors/%d?open=dns", ws, m.ID)
	has(t, c.get(path), 200, "Probe DNS lookup", fmt.Sprintf("%.3f ms", float64(info.Duration)/float64(time.Millisecond)), "Lookup at")
	if err := a.Repo.Save(ctx, &m, nil); err != nil {
		t.Fatal(err)
	}
	lacks(t, c.get(path), "Probe DNS lookup")
}

func TestBadgePrecision(t *testing.T) {
	for down, want := range map[int64]string{1: "99.99%", 60: "99.93%", 432: "99.5%", 28800: "66.67%", 86400: "0%"} {
		if got := (Summary{checks: 86400, failed: down}).badge(); got != want {
			t.Errorf("%d failed checks: got %s, want %s", down, got, want)
		}
	}
}

func TestAvailabilityBadge(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("A", c)
	m := a.monitor(ws, "Shop", "https://shop.example.com/")
	base := fmt.Sprintf("/w/%d/monitors/%d", ws, m.ID)
	badge := func(state, value string) string {
		return fmt.Sprintf(`class="availability %s" title="%s · %s availability over the last 24 hours"`, strings.ToLower(state), state, value)
	}
	has(t, c.get(base), 200, `class="availability wait" title="Waiting · – availability over the last 24 hours"`)
	a.record(m, 200)
	has(t, c.get(base), 200, badge("Up", "100%"))
	a.record(m, check.Failed|503)
	has(t, c.get(base), 200, badge("Failing", "50%"), "<dd>50.000%</dd>")
	a.record(m, check.Failed|503)
	a.record(m, check.Failed|503)
	has(t, c.get(base), 200, badge("Down", "25%"), "24-hour availability </span>25%</span>", "<dd>25.000%</dd>")
	a.record(m, 200)
	has(t, c.get(base+"?r=7d"), 200, badge("Up", "40%"))
	a.now += 5400
	a.record(m, 200)
	w := c.get(base)
	match := regexp.MustCompile(`<dt>Availability</dt><dd>([^<]+)</dd>`).FindStringSubmatch(w.Body.String())
	if len(match) != 2 || match[1] == "100%" {
		t.Fatal("missing downtime after gap")
	}
	has(t, w, 200, badge("Up", "50%"))
	if err := a.Engine.Pause(ctx, ws, m.ID, true); err != nil {
		t.Fatal(err)
	}
	has(t, c.get(base), 200, badge("Paused", "50%"))
	a.now += 2 * 86400
	c.post("/login", "login", "ada", "password", pw)
	has(t, c.get(base+"?r=7d"), 200, badge("Paused", "–"))
}

func TestFailedPauseResume(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("A", c)
	m := a.monitor(ws, "Shop", "https://shop.example.com/")
	path := fmt.Sprintf("/w/%d/monitors/%d", ws, m.ID)
	a.record(m, check.Failed|503)
	for _, paused := range []bool{true, false} {
		if err := a.Engine.Pause(ctx, ws, m.ID, paused); err != nil {
			t.Fatal(err)
		}
		a.now += 450
		state := "Failing"
		if paused {
			state = "Paused"
		}
		has(t, c.get(path), 200, state+" · 0% availability", "<dd>0.000%</dd>")
	}
	a.record(m, 200)
	has(t, c.get(path), 200, "Up · 50% availability", "<dd>50.000%</dd>")
}

func TestHeartbeat(t *testing.T) {
	cs := []check.Check{{At: t0, Code: 200}, {At: t0 + 60, Code: check.Failed | check.CodeTimeout}}
	s := string(heartbeat(cs, false, time.UTC))
	rects := regexp.MustCompile(`<rect class="(\w+)" x="\d+" width="6" height="14"/>`).FindAllStringSubmatch(s, -1)
	if len(rects) != 30 || strings.Count(s, "<rect") != 30 {
		t.Fatalf("%d equal bars of %d", len(rects), strings.Count(s, "<rect"))
	}
	if rects[27][1] != "off" || rects[28][1] != "ok" || rects[29][1] != "no" || !strings.Contains(s, "Failed: No response in time") {
		t.Error(s)
	}
	if s := string(heartbeat(cs, true, time.UTC)); strings.Count(s, `class="off"`) != 30 {
		t.Error("paused")
	}
}

func bucket(start int64, ph ...uint32) engine.Bucket {
	b := engine.Bucket{Start: start, End: start + 900, N: 15}
	if ph != nil {
		b.P95 = (*[6]uint32)(ph)
	}
	return b
}

func TestChart(t *testing.T) {
	const now = t0 + 86400
	r := engine.Ranges[0]
	bs := []engine.Bucket{bucket(t0, 10, 20, 30, 30, 10, 0), bucket(t0 + 900), bucket(t0+1800, 10, 20, 30, 30, 10, 0), bucket(t0 + 2700), bucket(now-900, 100, 0, 0, 0, 0, 0)}
	outs := []engine.Outage{{Started: t0 + 900, Ended: t0 + 1800, Code: check.Failed | 503}, {Started: now - 30, Code: check.CodeTimeout}}
	s := string(trendChart(bs, outs, r, now, time.UTC))
	if !strings.Contains(s, "Download &lt;1 ms") || !strings.Contains(s, "Download 10") {
		t.Error("download timing should distinguish sub-millisecond and whole millisecond values")
	}
	marks := regexp.MustCompile(`<rect class="out" x="([\d.]+)" y="24" width="([\d.]+)" height="184"/>`).FindAllStringSubmatch(s, -1)
	if len(marks) != 2 || marks[0][2] != "10.9" || marks[1][1] != "1089" || marks[1][2] != "3" {
		t.Errorf("outage marks %v", marks)
	}
	line := regexp.MustCompile(`class="p95" d="([^"]*)"`).FindStringSubmatch(s)[1]
	if strings.Count(line, "M") != 3 {
		t.Errorf("the line should break where no check passed: %s", line)
	}
	// Total 100 on a 0-100 scale is the top of the graph, for the line and the last layer.
	if !strings.HasPrefix(line, "M50 24H") || !strings.Contains(s, `class="ph f4" d="M50 42.4V24H`) {
		t.Errorf("layers do not add up to the line: %.900s", s)
	}
	if hasRedirects(bs) || strings.Contains(s, "f5") || strings.Contains(s, "NaN") {
		t.Error("redirect layer without redirects, or NaN")
	}
	bs[0].P95[check.Redirects] = 50
	if s := string(trendChart(bs, nil, r, now, time.UTC)); !hasRedirects(bs) || !strings.Contains(s, "f5") || !strings.Contains(s, "Redirects 50") {
		t.Error("no redirect layer")
	}
	if s := string(trendChart([]engine.Bucket{bucket(now - 900)}, outs[1:], r, now, time.UTC)); strings.Contains(s, "NaN") || !strings.Contains(s, "no successful checks") {
		t.Error("only failures: ", s)
	}
	if s := string(trendChart([]engine.Bucket{{Start: t0, End: t0 + 900}}, nil, r, now, time.UTC)); s != `<p class="empty">No checks ran in the last 24 hours.</p>` {
		t.Error(s)
	}
	prague, _ := time.LoadLocation("Europe/Prague")
	for _, r := range engine.Ranges {
		if n := len(axisTimes(r, now-r.Span, now, prague)); n < 5 || n > 8 {
			t.Errorf("%s: %d labels", r.Name, n)
		}
	}
}

func TestSummarize(t *testing.T) {
	const now = t0 + 86400
	bs := []engine.Bucket{bucket(t0, 10, 0, 0, 0, 0, 0), bucket(now-900, 1, 2, 3, 4, 5, 6)}
	s := summarize(bs, []engine.Outage{{Started: t0 - 600, Ended: t0 + 600}, {Started: now - 120}}, t0, now)
	if s.Availability != "100%" || s.Downtime != 720 || s.Outages != 2 || s.HighestP95 != 21 {
		t.Errorf("%+v", s)
	}
	if s := summarize(bs, nil, t0, now); s.Availability != "100%" {
		t.Errorf("%+v", s)
	}
	if s := summarize(bs, []engine.Outage{{Started: t0, Ended: t0 + 0}}, t0, now); s.Availability != "100%" {
		t.Errorf("%+v", s)
	}
	if s := summarize(nil, nil, t0, now); s.Availability != "–" || s.HighestP95 != -1 {
		t.Errorf("%+v", s)
	}
	// Added an hour ago and down for half of it.
	if s := summarize([]engine.Bucket{{Start: t0}, {Start: now - 3600, N: 2, Failed: 1}}, []engine.Outage{{Started: now - 1800}}, t0, now); s.Availability != "50.000%" {
		t.Errorf("%+v", s)
	}
}

// The app was off for most of the range while an incident was open.
func TestAppOffDuringOutage(t *testing.T) {
	const now = t0 + 86400
	var bs []engine.Bucket
	for s := int64(t0); s < now; s += 900 {
		b := engine.Bucket{Start: s, End: s + 900}
		if h := (s - t0) / 3600; h < 6 || h >= 18 { // off from hour 6 to 18
			b = bucket(s, 0, 0, 0, 10, 0, 0)
			if h == 5 || h == 18 {
				b.Failed = b.N
				b.P95 = nil
			}
		}
		bs = append(bs, b)
	}
	engine.MarkGaps(bs, 60, now)
	outs := []engine.Outage{{Started: t0 + 5*3600, Ended: t0 + 19*3600, Opened: t0 + 5*3600, Code: check.Failed | 503}}
	s := summarize(bs, outs, t0, now)
	if s.Downtime != 2*3600 || s.Outages != 1 || s.Availability != "83.333%" {
		t.Errorf("time without checks was counted: %+v", s)
	}
	svg := string(trendChart(bs, outs, engine.Ranges[0], now, time.UTC))
	marks := regexp.MustCompile(`class="out" x="[\d.]+" y="24" width="([\d.]+)"`).FindAllStringSubmatch(svg, -1)
	if len(marks) != 2 || marks[0][1] != "43.4" || marks[1][1] != "43.4" {
		t.Errorf("marks %v", marks)
	}
}

func TestDailyPeriodNames(t *testing.T) {
	const day = t0 - t0%86400
	ny, _ := time.LoadLocation("America/New_York")
	s := string(trendChart([]engine.Bucket{{Start: day, End: day + 86400, N: 1}}, nil, engine.Ranges[3], day+86400, ny))
	if want := "14 Jan 19:00:00–15 Jan 19:00:00 EST · 1 check · no successful"; !strings.Contains(s, want) {
		t.Errorf("the graph lacks %q", want)
	}
}

/* Incidents, alerts, channels */

func TestEvents(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("A", c)
	m := a.monitor(ws, "Shop", "https://x.example.com/")
	gone := a.monitor(ws, "Gone", "https://y.example.com/")
	a.exec("INSERT INTO channels(id,workspace_id,kind,name) VALUES(1,?,1,'Ops'),(2,?,2,'Call')", ws, ws)
	for i := 1; i <= 100; i++ { // pairs with equal times
		a.exec("INSERT INTO outages(id,monitor_id,started,ended,opened,fails,code) VALUES(?,?,?,?,?,3,33271)", i, m.ID, t0+i/2*600, t0+i/2*600+360, t0+i/2*600+120)
	}
	a.exec("INSERT INTO outages(id,monitor_id,started,ended,opened,fails,code) VALUES(200,?,?,?,NULL,1,1)", m.ID, t0+1, t0+2)
	a.exec("INSERT INTO outages(id,monitor_id,started,ended,opened,fails,code,by_pause) VALUES(201,?,?,?,?,3,1,1)", gone.ID, t0-900, t0-500, t0-700)
	for i := range 20 {
		a.exec("INSERT INTO alerts(monitor_id,channel_id,kind,created,done,attempts,fingerprint,cert_end) VALUES(?,1,3,?,?,1,?,?),(?,2,3,?,?,1,?,?)",
			m.ID, t0+i*600, t0+i*600, []byte{byte(i)}, t0+86400*30, m.ID, t0+i*600+5, t0+i*600+5, []byte{byte(i)}, t0+86400*30)
	}
	a.Repo.Delete(ctx, ws, gone.ID)

	seen, cursor, pages := map[string]bool{}, "", 0
	last := int64(1 << 60)
	for {
		evs, next, err := a.events(ctx, ws, 0, cursor, 50)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, e := range evs {
			k := fmt.Sprint(e.At, " cert ", e.CertEnd)
			if e.Outage != nil {
				k = fmt.Sprint("outage ", e.Outage.ID)
			} else if len(e.Alerts) != 2 {
				t.Errorf("a certificate warning has %d alerts", len(e.Alerts))
			}
			if seen[k] || e.At > last {
				t.Fatalf("%s repeated or out of order", k)
			}
			seen[k], last = true, e.At
		}
		if cursor = next; next == "" {
			break
		}
	}
	if len(seen) != 121 || pages != 3 || seen["outage 200"] {
		t.Errorf("%d events on %d pages", len(seen), pages)
	}
	page := c.get(fmt.Sprintf("/w/%d/incidents", ws))
	has(t, page, 200, "Show older", "Recovered in 6 min", "Status 503")
	older := regexp.MustCompile(`href="([^"]*before[^"]*)"`).FindStringSubmatch(page.Body.String())[1]
	has(t, c.get(older), 200, "Show newest")
	has(t, c.get(fmt.Sprintf("/w/%d/incidents?before=%d.1.0", ws, t0-800)), 200, "Gone (deleted)", "Ended when paused or changed")
	lacks(t, c.get(fmt.Sprintf("/w/%d/incidents?monitor=%d", ws, m.ID)), "Gone")
	has(t, c.get(fmt.Sprintf("/w/%d/incidents?before=x'--", ws)), 200)
}

func TestAlertStates(t *testing.T) {
	c := clock{time.UTC, t0} // 08:00
	for want, r := range map[string]AlertRow{
		"Delivered":                      {Kind: 1, Attempts: 1, Done: t0},
		"Slack answered with status 404": {Kind: 1, Attempts: 1, Done: t0, Error: "Slack answered with status 404"},
		"Retrying at 08:02. Slow down":   {Kind: 1, Attempts: 3, Next: t0 + 120, Error: "Slow down"},
		"Waiting to be sent":             {Kind: 2, Next: t0},
	} {
		if v := r.view(c); v.State.Text != want {
			t.Errorf("%q, want %q", v.State.Text, want)
		}
	}
	if v := (AlertRow{Kind: 3, Attempts: 3, Channel: "Ops (Slack)", Done: t0}).view(c); v.Text != "Expiry warning to Ops (Slack), 3 attempts" {
		t.Error(v.Text)
	}
}

func TestChannelPages(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	base := fmt.Sprintf("/w/%d/channels", a.workspace("A", c))
	has(t, c.get(base+"/new?kind=2"), 200, "Add Telegram channel", "Bot token", "Chat", `type="password" value="" autocomplete="new-password"`)
	has(t, c.get(fmt.Sprintf("/w/%d/monitors/new", 1)), 200, `aria-label="Header 0 value" autocomplete="off"`)
	has(t, c.post(base+"/new", "kind", "1", "name", "Ops", "url", "https://evil.example/x"), 422, "Enter the webhook address from Slack", `value="Ops"`)
	hook := "https://hooks.slack.com/services/T/B/s3cret"
	if w := c.post(base+"/new", "kind", "1", "name", "Ops", "url", hook); w.Code != 303 {
		t.Fatal(w.Code)
	}
	has(t, c.get(base), 200, "Ops", "Slack", "0 monitors", "Nothing sent yet", "Channel saved")
	w := c.get(base + "/1/edit")
	has(t, w, 200, "Stored. Type to replace.")
	lacks(t, w, "s3cret")
	c.post(base+"/1/edit", "name", "Ops 2", "url", "")
	if ch, _ := a.Channels.Get(ctx, 1, 1); ch.URL != hook || ch.Name != "Ops 2" {
		t.Errorf("%+v", ch)
	}
	c.post(base + "/1/test")
	has(t, c.get(base), 200, "Test message delivered to Ops 2")
	a.send = func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 404, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("no_service"))}, nil
	}
	c.post(base + "/1/test")
	has(t, c.get(base), 200, "was not delivered", "no_service")
	c.post(base + "/1/delete")
	has(t, c.get(base), 200, "No alert channels yet")
}

/* People */

func TestMembersAndInvitations(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("Shop", c)
	base := fmt.Sprintf("/w/%d", ws)
	w := c.post(base+"/members", "role", "2")
	has(t, w, 200, "It works once")
	link := regexp.MustCompile(`https://m\.example(/invite/[\w-]{43})`).FindStringSubmatch(w.Body.String())[1]
	lacks(t, c.get(base+"/members"), link)
	has(t, c.get(base+"/members"), 200, "Anyone with the link")

	g := a.client()
	p := g.get(link)
	has(t, p, 200, "workspace “Shop” as an editor", "Create account and join", "/login?next=/invite/")
	if p.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Error("the link may leak in the Referer header")
	}
	has(t, g.post(link, "name", "Bob", "login", "ada", "password", pw), 422, "taken")
	has(t, g.post(link, "name", "Bob", "login", "bob", "password", pw), 303)
	has(t, g.get(base+"/monitors"), 200, "You joined the workspace", "Shop")
	has(t, g.get(link), 404, "not valid")
	has(t, a.client().post(link, "name", "Eve", "login", "eve", "password", pw), 404)
	if a.count("users WHERE login='eve'") != 0 {
		t.Error("a used invitation created an account")
	}

	var bob int64
	a.DB.R.QueryRow("SELECT id FROM users WHERE login='bob'").Scan(&bob)
	c.post(fmt.Sprintf("%s/members/%d/role", base, c.id), "role", "1")
	has(t, c.get(base+"/members"), 200, "needs at least one owner")
	c.post(fmt.Sprintf("%s/members/%d/role", base, bob), "role", "1")
	has(t, g.get(base+"/monitors/new"), 403)
	c.post(fmt.Sprintf("%s/members/%d/role", base, bob), "role", "0")
	has(t, g.get(base+"/monitors"), 404)

	// Someone who already has an account just accepts.
	w = c.post(base+"/members", "role", "1")
	link = regexp.MustCompile(`https://m\.example(/invite/[\w-]{43})`).FindStringSubmatch(w.Body.String())[1]
	has(t, g.get(link), 200, "You are signed in as Bob", "Join workspace")
	has(t, g.post(link), 303)
	has(t, g.get(base+"/monitors"), 200)

	// An invitation for an address cannot be accepted by another local user.
	a.Cfg.OIDC, a.OIDC = &config.OIDC{Name: "Company login"}, &auth.Provider{}
	token, _ := a.Auth.Invite(ctx, ws, auth.Viewer, "eve@x.example")
	w = g.get("/invite/" + token)
	has(t, w, 200, "You are signed in as Bob", "Company login", "/oidc/start?invite=")
	lacks(t, w, "Join workspace")

	c.post(base+"/rename", "name", "Shop 2")
	has(t, c.get(base+"/members"), 200, "Workspace renamed", "Shop 2")
}

func TestAccountPage(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	phone := a.client()
	r := httptest.NewRequest("POST", "https://m.example/login", strings.NewReader("login=ada&password="+url.QueryEscape(pw)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 15) Chrome/140.0 Mobile Safari/537.36")
	phone.do(r)
	w := c.get("/account")
	has(t, w, 200, "Chrome on Android", "(current)")
	hash := regexp.MustCompile(`name="session" value="(\w+)"`).FindStringSubmatch(w.Body.String())[1]
	c.post("/account/sessions/revoke", "session", hash)
	if phone.get("/account").Code != 303 || c.get("/account").Code != 200 {
		t.Error("revoking ended the wrong session")
	}
	has(t, c.post("/account", "form", "zone", "tz", "Mars/Base"), 422, "This time zone is not known")
	has(t, c.post("/account", "form", "zone", "tz", "Europe/Prague"), 303)
	has(t, c.get("/account"), 200, "Time zone saved", "09:00") // 08:00 UTC
	has(t, c.post("/account", "form", "password", "old", "nope", "new", "another long one"), 422, "current password is wrong")
	has(t, c.post("/account", "form", "password", "old", pw, "new", "another long one"), 303)
	has(t, a.client().post("/login", "login", "ada", "password", "another long one"), 303)
}

func TestWorkspaceAdmin(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", true)
	has(t, c.get("/"), 200, "Create a workspace to start")
	if l := c.post("/admin/workspaces", "name", "Ops").Header().Get("Location"); l != "/w/1/monitors" {
		t.Error(l)
	}
	a.monitor(1, "Shop", "https://x.example.com/")
	has(t, c.post("/admin/workspaces/1/delete", "confirm", "ops"), 422, "was not deleted")
	has(t, c.post("/admin/workspaces/1/delete", "confirm", "Ops"), 303)
	if a.count("workspaces")+a.count("monitors") != 0 {
		t.Error("something remains")
	}
	has(t, c.get("/admin/workspaces"), 200, "Workspace deleted", "There are no workspaces")
}

/* Pages in general */

func TestAppJSSize(t *testing.T) {
	if n := len(assets["app.js"]); n >= 3072 {
		t.Errorf("app.js is %d bytes", n)
	}
}

func TestStaticCaching(t *testing.T) {
	a := newApp(t)
	c := a.client()
	css := regexp.MustCompile(`/static/app\.css\?\w{16}`).FindString(c.get("/login").Body.String())
	w := c.get(css)
	if css == "" || !strings.Contains(w.Header().Get("Cache-Control"), "max-age=31536000") || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/css") {
		t.Errorf("%s %v", css, w.Header())
	}
	if g := c.get("/static/app.css").Header().Get("Cache-Control"); g != "no-store" {
		t.Errorf("without a hash: %s", g)
	}
	has(t, c.get("/static/server.go"), 404)
}

func TestMarkup(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", true)
	ws := a.workspace("A", c)
	a.exec("INSERT INTO channels(workspace_id,kind,name) VALUES(?,1,'Ops')", ws)
	m := a.monitor(ws, "Shop", "https://x.example.com/", monitors.Header{Name: "X-Key", Value: "v"})
	a.record(m, 200)
	token, _ := a.Auth.Invite(ctx, ws, auth.Viewer, "")
	pages := []string{"/account", "/admin/workspaces", "/nothing", "/invite/" + token}
	for _, rt := range a.workspaceRoutes() {
		if method, p := fill(rt.pattern, ws, m.ID, 1, c.id); method == "GET" {
			pages = append(pages, p)
		}
	}
	check := func(c *client, p string) {
		h := c.get(p).Body.String()
		if n := strings.Count(h, "<h1"); n != 1 {
			t.Errorf("%s has %d h1", p, n)
		}
		if regexp.MustCompile(`(?i)\sstyle=|<style|\son\w+=|<script>`).MatchString(h) {
			t.Errorf("%s has inline style or script", p)
		}
		for _, x := range regexp.MustCompile(`<(input|select)[^>]*>`).FindAllString(h, -1) {
			id := regexp.MustCompile(` id="([^"]+)"`).FindStringSubmatch(x)
			ok := strings.Contains(x, `type="hidden"`) || strings.Contains(x, "aria-label=") || strings.Contains(x, "checkbox") ||
				id != nil && strings.Contains(h, `<label for="`+id[1]+`"`)
			if !ok {
				t.Errorf("%s: no label for %s", p, x)
			}
		}
		for _, x := range regexp.MustCompile(`<svg[^>]*>`).FindAllString(h, -1) {
			if !strings.Contains(x, "aria-label=") && !strings.Contains(x, `class="plot" aria-hidden="true"`) {
				t.Errorf("%s: no text for %s", p, x)
			}
		}
		if strings.Contains(h, "%!") || strings.Contains(h, "ZgotmplZ") {
			t.Errorf("%s has a formatting error", p)
		}
	}
	for _, p := range pages {
		check(c, p)
	}
	check(a.client(), "/login")
	check(a.client(), "/invite/"+token)
}

func TestHealthOnlyLocal(t *testing.T) {
	a := newApp(t)
	for _, tc := range []struct {
		peer, forwarded string
		status          int
	}{{"127.0.0.1:5", "", 200}, {"[::1]:5", "", 200}, {"203.0.113.5:5", "", 404}, {"172.31.250.1:5", "", 404}, {"127.0.0.1:5", "203.0.113.5", 404}} {
		r := httptest.NewRequest("GET", "https://m.example/healthz", nil)
		r.RemoteAddr = tc.peer
		if tc.forwarded != "" {
			r.Header.Set("X-Forwarded-For", tc.forwarded)
		}
		has(t, a.client().do(r), tc.status)
	}
}

// A proxy and the app may disagree where a chunked request ends, so nothing
// may follow it on the same connection.
func TestChunkedClosesConnection(t *testing.T) {
	a := newApp(t)
	s := httptest.NewServer(a.h)
	defer s.Close()
	c, err := net.Dial("tcp", s.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprint(c, "POST /x HTTP/1.1\r\nHost: m.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /login HTTP/1.1\r\nHost: m.example\r\nConnection: close\r\n\r\n")
	b, _ := io.ReadAll(c)
	if n := strings.Count(string(b), "HTTP/1.1 "); n != 1 {
		t.Errorf("%d answers, want 1", n)
	}
}

func TestKnownBrowser(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	c.post("/logout")
	if c.jar["__Host-device"] == "" {
		t.Fatal("signing out forgot the browser")
	}
	for i := range 201 {
		a.Auth.Login(ctx, "ada", "wrong", fmt.Sprint(i), "")
	}
	has(t, a.client().post("/login", "login", "ada", "password", pw), 429)
	has(t, c.post("/login", "login", "ada", "password", pw), 303)
}

func TestErrorLogHidesTokens(t *testing.T) {
	a := newApp(t)
	var b bytes.Buffer
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr)
	a.DB.R.Close()
	has(t, a.client().get("/invite/secret-token%0Aforged"), 500)
	if s := b.String(); !strings.Contains(s, "/invite/{token}") || strings.Contains(s, "secret-token") || strings.Contains(s, "\nforged") {
		t.Errorf("log: %q", s)
	}
}

// Each person sees the workspaces they belong to, their own name and role, and
// no trace of other workspaces. That includes the administrator.
func TestOnlyOwnWorkspaces(t *testing.T) {
	a := newApp(t)
	admin, ann, ben := a.user("admin", true), a.user("ann", false), a.user("ben", false)
	red, blue := a.workspace("Red team", ann), a.workspace("Blue team", ben)
	a.workspace("Admin team", admin)
	a.monitor(red, "Red shop", "https://red.example.com/")
	a.monitor(blue, "Blue shop", "https://blue.example.com/")
	a.join(red, ben, auth.Viewer)

	w := ann.get(fmt.Sprintf("/w/%d/monitors", red))
	has(t, w, 200, "Red team", "Red shop", "User ann, owner")
	for _, p := range []string{fmt.Sprintf("/w/%d/monitors", red), fmt.Sprintf("/w/%d/monitors?q=shop", red), fmt.Sprintf("/w/%d/incidents", red), fmt.Sprintf("/w/%d/members", red), "/account"} {
		lacks(t, ann.get(p), "Blue", "Admin team")
	}
	has(t, ben.get(fmt.Sprintf("/w/%d/monitors", red)), 200, "Blue team", "User ben, viewer")
	has(t, ben.get(fmt.Sprintf("/w/%d/monitors", blue)), 200, "User ben, owner")
	for _, ws := range []int64{red, blue} { // the administrator is not a member either
		has(t, admin.get(fmt.Sprintf("/w/%d/monitors", ws)), 404)
	}
	has(t, ann.get(fmt.Sprintf("/switch?ws=%d", blue)), 404)
	if l := ben.get(fmt.Sprintf("/switch?ws=%d", blue)).Header().Get("Location"); l != fmt.Sprintf("/w/%d/monitors", blue) {
		t.Errorf("switch: %s", l)
	}
}

// Someone who tries out the link they made must not use it up.
func TestInvitationForMember(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("Shop", c)
	token, _ := a.Auth.Invite(ctx, ws, auth.Viewer, "")
	w := c.get("/invite/" + token)
	has(t, w, 200, "You are signed in as User ada", "already in this workspace as an owner")
	lacks(t, w, "Join workspace")
	has(t, c.post("/invite/"+token), 422)
	has(t, a.client().post("/invite/"+token, "name", "Bob", "login", "bob", "password", pw), 303)

	bob := a.user("eva", false)
	a.join(ws, bob, auth.Viewer)
	token, _ = a.Auth.Invite(ctx, ws, auth.Editor, "") // a better role still counts
	has(t, bob.get("/invite/"+token), 200, "Join workspace")
	has(t, bob.post("/invite/"+token), 303)
	has(t, bob.get(fmt.Sprintf("/w/%d/monitors", ws)), 200, "User eva, editor")
}
