package web

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"monitor/internal/auth"
	"monitor/internal/check"
	"monitor/internal/probe"
)

func TestGlobalNavigation(t *testing.T) {
	a := newApp(t)
	c := a.user("admin", true)
	owner := a.user("other", false)
	a.workspace("A", c)
	ws := a.workspace("B", owner)
	a.join(ws, c, auth.Viewer)
	a.workspace("C", owner)
	has(t, c.get("/w/2/monitors"), 200, `href="/admin/workspaces?ws=2"`, `href="/account?ws=2"`)
	for _, path := range []string{"/admin/workspaces", "/account"} {
		w := c.get(path + "?ws=2")
		has(t, w, 200, `href="/w/2/incidents"`, `href="/w/2/channels"`, `value="2" selected`, "User admin, viewer")
		lacks(t, w, `href="/w/2/members"`, `value="3" selected`)
		w = c.get(path + "?ws=3")
		has(t, w, 200, `href="/w/1/members"`, "User admin, owner")
		lacks(t, w, `href="/w/3/`)
	}
	has(t, c.post("/admin/workspaces?ws=2", "name", ""), 422, `href="/w/2/channels"`)
	if got := c.post("/account?ws=2", "form", "zone", "tz", "UTC").Header().Get("Location"); got != "/account?ws=2" {
		t.Fatal(got)
	}
	has(t, c.get("/w/3/monitors?ws=1"), 404)
}

func TestRefreshControls(t *testing.T) {
	a := newApp(t)
	owner := a.user("ada", false)
	viewer := a.user("view", false)
	ws := a.workspace("W", owner)
	a.join(ws, viewer, auth.Viewer)
	m := a.monitor(ws, "Shop", "https://www.example.org")
	path := fmt.Sprintf("/w/%d/monitors/%d", ws, m.ID)
	refresh := path + "/refresh?kind=dns&q=Shop&r=7d"
	has(t, owner.get(path), 200, "Refresh Domain", "Refresh DNS")
	lacks(t, viewer.get(path), "Refresh Domain", "Refresh DNS")
	has(t, viewer.post(refresh), 403)
	has(t, owner.post(path+"/refresh?kind=tls"), 404)
	if n := a.count("refreshes"); n != 0 {
		t.Fatal(n)
	}
	w := owner.post(refresh)
	has(t, w, 303)
	got := w.Header().Get("Location")
	if got != path+"?open=dns&q=Shop&r=7d#validity" {
		t.Fatal(got)
	}
	has(t, owner.get(strings.Split(got, "#")[0]), 200, `data-d="dns" open`, "Refresh queued", "7 days</legend>")
	has(t, owner.post(refresh), 303)
	has(t, owner.get(path), 200, "already requested")
	a.exec("UPDATE refreshes SET pending=0")
	has(t, owner.get(path), 200, "Available at")
	a.now += 300
	lacks(t, owner.get(path), "Available at")
	a.exec("UPDATE monitors SET paused=1")
	lacks(t, owner.get(path), "Refresh DNS", "Refresh Domain")
	has(t, owner.post(refresh), 303)
	if a.count("refreshes WHERE pending=1") != 0 {
		t.Fatal("queued while paused")
	}
}

func TestLastSuccessfulChecks(t *testing.T) {
	a := newApp(t)
	c := a.user("ada", false)
	ws := a.workspace("W", c)
	m := a.monitor(ws, "Shop", "https://www.example.org")
	path := fmt.Sprintf("/w/%d/monitors/%d", ws, m.ID)
	a.exec("UPDATE monitors SET domain='example.org'")
	a.exec("INSERT INTO domains(name,checked,next_at,error) VALUES('example.org',?,?,'Registry unavailable')", a.now-100, a.now+999)
	a.exec("INSERT INTO dns VALUES(?,?,?,?,?,?,?,?)", m.ID, a.now, a.now-200, 4, "test", "A 192.0.2.1", "Name not found", a.now-100)
	cert := &probe.Cert{NotAfter: time.Unix(a.now+86400*90, 0), Subject: "Sample"}
	save := func(crt *probe.Cert) {
		a.now += 60
		if err := a.Engine.Record(ctx, m, probe.Result{Check: check.Check{At: a.now, Code: 503}, Cert: crt}); err != nil {
			t.Fatal(err)
		}
	}
	save(cert)
	save(cert)
	last := time.Unix(a.now, 0).UTC().Format("2 Jan 2006 15:04:05")
	has(t, c.get(path), 200, last, "Stale · Registered", "Stale · Name not found", "<td>192.0.2.1</td>", "Registry unavailable")
	save(nil)
	w := c.get(path)
	has(t, w, 200, "Stale · Valid until", last)
	if n := strings.Count(w.Body.String(), "Last successful check"); n != 3 {
		t.Fatal(n)
	}
	cert.Error = "Unknown issuer"
	save(cert)
	w = c.get(path)
	has(t, w, 200, "Unknown issuer", "Last seen", last)
	lacks(t, w, "Stale · Unknown issuer")
	cert.Error = ""
	save(cert)
	lacks(t, c.get(path), "Unknown issuer", "Stale · Valid until", last)
}
