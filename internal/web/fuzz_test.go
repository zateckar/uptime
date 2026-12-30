package web

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"monitor/internal/alert"
	"monitor/internal/auth"
)

// marker shows up unescaped in a page if escaping is missing anywhere.
const marker = `<xss a='b' c="d">`

// FuzzRequests sends odd input to every page, as a stranger and as each kind
// of user. No request may crash the app, cause a server error or come back
// as markup, and strangers may see only the public pages.
func FuzzRequests(f *testing.F) {
	a := newApp(f)
	admin := a.user("admin", true)
	ws := a.workspace("A", admin)
	if admin.post("/w/1/variables/new", "name", "TEST", "value", "sample").Code != 303 {
		f.Fatal("variable fixture")
	}
	m := a.monitor(ws, "Shop", "https://shop.example.com/")
	ch := alert.Channel{Workspace: ws, Kind: alert.Slack, Name: "Ops", Config: alert.Config{URL: "https://hooks.slack.com/services/T0/B0/x"}}
	if err := a.Channels.Save(ctx, &ch); err != nil {
		f.Fatal(err)
	}
	viewer := a.user("viewer", false)
	a.join(ws, viewer, auth.Viewer)
	clients := []*client{admin, viewer, a.client()}

	routes := []string{"GET /", "GET /switch", "GET /account", "POST /account", "POST /account/sessions/revoke", "GET /admin/workspaces", "POST /admin/workspaces"}
	for _, rt := range a.workspaceRoutes() {
		if !strings.HasSuffix(rt.pattern, "/delete") && !strings.HasSuffix(rt.pattern, "/role") { // the next requests still need these
			method, p := fill(rt.pattern, ws, m.ID, ch.ID, viewer.id)
			routes = append(routes, method+" "+p)
		}
	}
	private := len(routes)
	routes = append(routes, "GET /login", "POST /login", "GET /setup", "POST /setup", "GET /invite/x", "POST /invite/x", "GET /oidc/start", "GET /oidc/callback", "GET /static/x", "GET /x")
	keys := []string{"name", "url", "expect", "keyword", "hn", "hv", "hs", "channel", "every", "kind", "token", "chat", "role", "email", "invitation", "login", "password", "next", "period", "q", "range", "timezone", "session", "current", "new", "ws", "body", "remove_body", "rules", "secret", "value", "item", "key"}
	good := map[string]string{"name": "Shop", "url": "https://shop.example.com/", "method": "GET", "every": "60", "timeout": "10", "expect": "200-299", "threshold": "3", "redirects": "5", "cert_days": "14"}

	for i := range routes {
		f.Add(uint8(i), uint8(0), uint8(i), marker, "", "")
		f.Add(uint8(i), uint8(0), uint8(0), "\x00\xff\r\nSet-Cookie: x=1", "a=%zz&;", "\xff\x00")
		f.Add(uint8(i), uint8(1), uint8(i+7), "-9223372036854775809", "period=9999999999999999999", "x")
		f.Add(uint8(i), uint8(2), uint8(17), "//evil.example", "next=/\\evil.example", "' OR 1=1--")
	}
	f.Fuzz(func(t *testing.T, route, who, key uint8, value, query, cookie string) {
		n := int(route) % len(routes)
		method, path, _ := strings.Cut(routes[n], " ")
		c := clients[int(who)%len(clients)]
		if len(c.jar) == 0 && c != clients[2] {
			t.Fatal("signed out")
		}
		a.now++
		v := url.Values{}
		for k, x := range good {
			v.Set(k, x)
		}
		v.Set(keys[int(key)%len(keys)], value)
		body := ""
		if method == "POST" {
			body = v.Encode()
		} else {
			query += "&" + v.Encode()
		}
		r := httptest.NewRequest(method, "https://m.example"+path, strings.NewReader(body))
		r.URL.RawQuery, r.RequestURI = query, path+"?"+query
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("X-Forwarded-For", cookie)
		r.Header.Add("Cookie", "__Host-flash="+cookie)
		check := func(w *httptest.ResponseRecorder) {
			if w.Code >= 500 {
				t.Fatalf("%s as %d with %s=%q: status %d", routes[n], int(who)%3, keys[int(key)%len(keys)], value, w.Code)
			}
			if b := w.Body.String(); strings.Contains(b, "<xss") || strings.Contains(b, "ZgotmplZ") {
				t.Fatalf("%s: input came back as markup", routes[n])
			}
			for k, vs := range w.Header() {
				if strings.ContainsAny(strings.Join(vs, ""), "\r\n") {
					t.Fatalf("%s: line break in %s", routes[n], k)
				}
			}
			if l := w.Header().Get("Location"); l != "" && (!strings.HasPrefix(l, "/") || strings.HasPrefix(l, "//") || strings.HasPrefix(l, `/\`)) {
				t.Fatalf("%s: redirect to %q", routes[n], l)
			}
		}
		saved := map[string]string{}
		for k, x := range c.jar {
			saved[k] = x
		}
		w := c.do(r)
		check(w)
		if c == clients[2] && n < private && (w.Code != 303 || !strings.HasPrefix(w.Header().Get("Location"), "/login")) && w.Code != 400 {
			t.Fatalf("%s is open to strangers: status %d", routes[n], w.Code)
		}
		delete(saved, "__Host-flash")
		c.jar = saved
		if method == "POST" && c == admin { // what was stored must also be shown safely
			for _, rt := range a.workspaceRoutes() {
				if g, p := fill(rt.pattern, ws, m.ID, ch.ID, viewer.id); g == "GET" {
					w := c.get(p)
					check(w)
					if w.Code != 200 {
						t.Fatalf("%s after %s with %s=%q: status %d", p, routes[n], keys[int(key)%len(keys)], value, w.Code)
					}
				}
			}
			check(c.get("/account"))
			check(c.get("/admin/workspaces"))
		}
	})
}
