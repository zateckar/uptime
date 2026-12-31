package web

import (
	"bytes"
	"compress/gzip"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"monitor/internal/auth"
)

func TestChartActualSpan(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", false)
	ws := a.workspace("Shop", c)
	m := a.monitor(ws, "Shop", "https://shop.example.org/")
	a.now += 97
	a.record(m, 200)
	a.record(m, 200)
	a.now += 3600 - 120
	for _, tc := range []struct{ rg, interval, start string }{
		{"30d", "1 hour", "1090.6"}, {"90d", "3 hours", "1091.5"},
	} {
		w := c.get("/w/1/monitors/1?static=1&r=" + tc.rg)
		has(t, w, 200, "grouped by "+tc.interval, "15 Jan 08:01:37–09:00:00 UTC · 2 checks", `class="p95" d="M`+tc.start+" ", `class="ph f0" d="M`+tc.start+" ")
		if tc.rg == "90d" {
			has(t, w, 200, `class="sample"`)
		}
	}
	// A heartbeat counts immediately, even at the exact end of the graph.
	other := a.monitor(ws, "New", "https://new.example.org")
	a.record(other, 200)
	a.now -= 60
	has(t, c.get("/w/1/monitors/2?static=1&r=90d"), 200, `class="sample"`, "1 check · 95th percentile", "<dd>100%</dd>")
}

func TestTimedCompressedPage(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", true)
	a.workspace("Shop", c)
	for _, path := range []string{"/account", "/admin/workspaces", asset("app.css"), asset("app.js")} {
		plain := c.get(path)
		req := httptest.NewRequest("GET", "https://m.example"+path, nil)
		req.Header.Set("Accept-Encoding", "br, gzip")
		w := c.do(req)
		if w.Header().Get("Content-Encoding") != "gzip" {
			t.Fatal(path, w.Header())
		}
		z, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(z)
		z.Close()
		if err != nil || !bytes.Equal(plain.Body.Bytes(), data) {
			t.Fatalf("%s: compressed page differs: %v", path, err)
		}
		if strings.HasPrefix(path, "/static/") {
			continue
		}
		if !regexp.MustCompile(`^app;dur=[0-9]+\.[0-9]{2}$`).MatchString(w.Header().Get("Server-Timing")) {
			t.Fatal(w.Header())
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("private HTML cached")
		}
	}
	icon := asset("icon.svg")
	has(t, c.get("/account"), 200, icon)
	if !strings.Contains(c.get(icon).Header().Get("Cache-Control"), "immutable") {
		t.Fatal("icon isn't cacheable")
	}
}

func TestDialogNavigation(t *testing.T) {
	a := newApp(t)
	c := a.user("editor", false)
	ws := a.workspace("Shop", c)
	path := "/w/" + strconv.FormatInt(ws, 10) + "/monitors/new"
	post := func(address string) *httptest.ResponseRecorder {
		kv := form("url", address)
		values := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			values.Add(kv[i], kv[i+1])
		}
		req := httptest.NewRequest("POST", "https://m.example"+path, strings.NewReader(values.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Dialog", "1")
		return c.do(req)
	}
	has(t, post("ftp://bad"), 422, "Nothing was saved")
	w := post("https://shop.example.org/")
	has(t, w, 204)
	if w.Header().Get("Location") != "/w/1/monitors/1" || w.Body.Len() != 0 {
		t.Fatal(w)
	}
	has(t, c.get(w.Header().Get("Location")), 200, "Monitor saved")
	has(t, c.post(path, form()...), 303)
}

func (c *client) live(path, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "https://m.example"+path, nil)
	r.Header.Set("X-Live", key)
	return c.do(r)
}

func TestLiveSkipsUnchangedTemplates(t *testing.T) {
	var calls []string
	tmpl := template.Must(template.New("test").Funcs(template.FuncMap{
		"draw": func(name string) string { calls = append(calls, name); return name },
	}).Parse(`{{define "detail"}}{{draw "detail"}}{{end}}{{define "foot"}}{{draw "foot"}}{{end}}`))
	h := http.Header{}
	var b bytes.Buffer
	for _, updated := range []string{"08:00", "08:00", "08:01"} {
		if err := renderLive(&b, h, tmpl, h.Get("X-Live"), page{Updated: updated}); err != nil {
			t.Fatal(err)
		}
	}
	if got := strings.Join(calls, " "); got != "detail foot foot" {
		t.Fatal("unexpected template executions", got)
	}
}

func TestLiveFragments(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", false)
	ws := a.workspace("Shop", c)
	m := a.monitor(ws, "API", "https://api.example.org")
	a.record(m, 200)
	const path = "/w/1/monitors/1"
	w := c.live(path, "switch")
	has(t, w, 200, "<h1>API</h1>", "Check now")
	lacks(t, w, "<footer", "data-live=\"tiles\"", "<html")
	w = c.live(path, "-")
	has(t, w, 200, "data-live=\"chart\"", "data-live=\"tiles\"", "<footer")
	full := c.get(path).Body.String()
	fragments := regexp.MustCompile(`(?s)<main .*?</main>|<div class="tiles".*?</div>|<footer .*?</footer>`).FindAllString(w.Body.String(), -1)
	if len(fragments) != 3 {
		t.Fatal("expected detail, tiles and footer")
	}
	for _, fragment := range fragments {
		if !strings.Contains(full, fragment) {
			t.Fatal("live fragment differs from the full page")
		}
	}
	key := w.Header().Get("X-Live")
	w = c.live(path, key)
	has(t, w, 204)
	if w.Body.Len() != 0 || w.Header().Get("X-Live") != key {
		t.Fatal("unchanged fragments sent twice")
	}
	a.now++
	w = c.live(path, key)
	has(t, w, 204)
	lacks(t, w, "data-live=\"tiles\"", "<footer")
	other := a.user("other", false)
	has(t, other.live(path, "switch"), 404)
	a.join(ws, other, auth.Viewer)
	w = other.live(path, w.Header().Get("X-Live"))
	has(t, w, 200, "<h1>API</h1>")
	lacks(t, w, "Check now", "/edit", "Pause")
	w = other.live("/w/1/incidents", "-")
	has(t, w, 200, "data-live=\"events\"", "<footer")
	has(t, other.live("/w/1/incidents", w.Header().Get("X-Live")), 204)
}

func TestLiveInputs(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", false)
	ws := a.workspace("Shop", c)
	m := a.monitor(ws, "API", "https://api.example.org")
	side := a.monitor(ws, "Other", "https://other.example.org")
	const path = "/w/1/monitors/1"
	key := "-"
	poll := func() *httptest.ResponseRecorder {
		w := c.live(path, key)
		key = w.Header().Get("X-Live")
		return w
	}
	has(t, poll(), 200, "No checks ran")
	a.now += 15
	has(t, poll(), 204) // empty graph has no moving axis
	a.now += 45
	w := poll()
	has(t, w, 200, "Updated 08:01")
	lacks(t, w, "<main", `class="tiles"`)

	a.record(m, 200)
	has(t, poll(), 200, `class="series"`, `class="tiles"`)
	// Neither the selected monitor nor the clock changes. Only the sidebar
	// should update, even when the second check leaves its status green.
	for range 2 {
		a.now += 60
		has(t, poll(), 200, "<footer")
		a.record(side, 200)
		a.now -= 60
		w = poll()
		has(t, w, 200, `class="tiles"`, "Passed")
		lacks(t, w, "<main", "<footer")
		has(t, poll(), 204)
	}
	a.exec("UPDATE users SET tz='Europe/Prague'")
	has(t, poll(), 200, `class="series"`, "09:01 Passed", "Updated 09:04")
	has(t, poll(), 204)
}
