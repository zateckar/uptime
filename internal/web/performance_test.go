package web

import (
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"monitor/internal/check"
	"monitor/internal/monitors"
	"monitor/internal/probe"
)

// BenchmarkMixed exercises the Linux PGO candidate against real loopback TLS,
// encrypted request settings, writes, incidents, rollups and dashboard reads.
// The target runs in the test process, so this is not a production profile.
func BenchmarkMixed(b *testing.B) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if r.URL.Path == "/fail" {
			w.WriteHeader(503)
		}
		io.WriteString(w, "ok")
	}))
	defer site.Close()
	pool := x509.NewCertPool()
	pool.AddCert(site.Certificate())
	prober := probe.Prober{Roots: pool, Policy: probe.Policy{Allow: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}}
	for _, count := range []int{20, 50} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			a := newApp(b)
			c := a.user("operator", true)
			ws := a.workspace("Operations", c)
			a.exec("UPDATE users SET tz='Europe/Prague'")
			for i := range count {
				m := monitors.Defaults()
				m.Workspace, m.URL, m.Name = ws, site.URL+"/ok", fmt.Sprintf("Service %d", i)
				if i == 0 {
					m.URL = site.URL + "/fail"
				}
				if i%4 == 0 {
					m.Method, m.Body = "POST", strings.Repeat("x", 1024)
				}
				if err := a.Repo.Save(ctx, &m, nil); err != nil {
					b.Fatal(err)
				}
			}
			round := 0
			for b.Loop() {
				for id := 1; id <= count; id++ {
					m, err := a.Repo.ActiveOne(ctx, int64(id))
					if err != nil {
						b.Fatal(err)
					}
					r := prober.Do(ctx, m)
					if (id == 1 && r.Code != check.Failed|503) || (id != 1 && !r.OK()) {
						b.Fatal(r.Code)
					}
					r.At = a.now
					if err := a.Engine.Record(ctx, m, r); err != nil {
						b.Fatal(err)
					}
				}
				round++
				a.now += 60
				if round%15 == 0 {
					if err := a.Engine.Trends.Roll(ctx, a.now); err != nil {
						b.Fatal(err)
					}
				}
				for i := 0; i < 4; i++ {
					req := httptest.NewRequest("GET", fmt.Sprintf("https://m.example/w/1/monitors/%d", 2+i), nil)
					req.Header.Set("Accept-Encoding", "gzip")
					if w := c.do(req); w.Code != 200 {
						b.Fatal(w.Code)
					}
				}
			}
		})
	}
}

// BenchmarkPages measures a signed-in request including HTML and compression,
// without a network or browser. Use a named zone to exercise local formatting.
func BenchmarkPages(b *testing.B) {
	a := newApp(b)
	c := a.user("operator", true)
	ws := a.workspace("Operations", c)
	a.exec("UPDATE users SET tz='Europe/Prague'")
	add := func(i int) {
		m := a.monitor(ws, fmt.Sprintf("API %03d", i), "https://api.example.org/health")
		a.exec("UPDATE monitors SET first_check=?,created=? WHERE id=?", a.now-86400, a.now-86400, m.ID)
		for h := a.now/3600 - 24; h < a.now/3600; h++ {
			var data []byte
			for j := range 60 {
				data = (check.Check{At: h*3600 + int64(j)*60, Code: 200, Phases: [6]uint16{5, 10, 20, uint16(i + j + 50), 5}}).Append(data)
			}
			a.exec("INSERT INTO recent VALUES(?,?,?)", m.ID, h, data)
		}
	}
	add(1)
	bench := func(name, path string) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				r := httptest.NewRequest("GET", "https://m.example"+path, nil)
				r.Header.Set("Accept-Encoding", "gzip")
				if w := c.do(r); w.Code != 200 {
					b.Fatal(w.Code)
				}
			}
		})
	}
	bench("workspaces", "/admin/workspaces?ws=1")
	bench("account", "/account?ws=1")
	bench("incidents", "/w/1/incidents")
	bench("single", "/w/1/monitors/1")
	for i := 2; i <= 50; i++ {
		add(i)
	}
	bench("fifty", "/w/1/monitors/1")
	live := func(mode string) {
		b.Run(mode, func(b *testing.B) {
			initial := a.now
			defer func() { a.now = initial }()
			key, path := "-", "/w/1/monitors/1"
			if mode == "incidentsLive" {
				path = "/w/1/incidents"
			}
			if mode == "busy" {
				defer a.exec("DELETE FROM recent WHERE hour=?", initial/3600)
			}
			for b.Loop() {
				if mode == "switch" {
					key = mode
				}
				if mode == "updated" || mode == "busy" {
					a.now = initial + (a.now-initial+15)%60
				}
				if mode == "busy" {
					// Change 12 of 50 heartbeats between polls. Exclude fixture writes.
					b.StopTimer()
					if (a.now-initial)%30 == 0 {
						a.exec("DELETE FROM recent WHERE hour=?", initial/3600)
					} else {
						data := check.Check{At: a.now, Code: 200}.Append(nil)
						a.exec("INSERT INTO recent SELECT id,?,? FROM monitors WHERE id BETWEEN 2 AND 13", initial/3600, data)
					}
					b.StartTimer()
				}
				req := httptest.NewRequest("GET", "https://m.example"+path, nil)
				req.Header.Set("Accept-Encoding", "gzip")
				req.Header.Set("X-Live", key)
				w := c.do(req)
				key = w.Header().Get("X-Live")
				if key == "" || w.Code != 200 && w.Code != 204 {
					b.Fatal(w.Code)
				}
			}
		})
	}
	for _, mode := range []string{"switch", "unchanged", "updated", "busy"} {
		live(mode)
	}
	bench("filtered", "/w/1/monitors/1?q=API+001")
	a.exec("INSERT INTO channels(id,workspace_id,kind,name) VALUES(1,1,1,'Operations')")
	for i := 1; i <= 50; i++ {
		at := a.now - int64(i)*900
		a.exec("INSERT INTO outages(id,monitor_id,started,ended,opened,fails,code) VALUES(?,1,?,?,?,?,503)", i, at, at+300, at+120, 5)
		a.exec("INSERT INTO alerts(monitor_id,channel_id,outage_id,kind,created,done) VALUES(1,1,?,1,?,?)", i, at+120, at+125)
	}
	bench("history", "/w/1/incidents")
	live("incidentsLive")
	b.Run("roll", func(b *testing.B) {
		// Normal maintenance tick with all completed periods already saved.
		if err := a.Engine.Trends.Roll(ctx, a.now+180); err != nil {
			b.Fatal(err)
		}
		for b.Loop() {
			if err := a.Engine.Trends.Roll(ctx, a.now+900); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkRecord(b *testing.B) {
	a := newApp(b)
	ws := a.workspace("Operations", a.user("operator", true))
	m := a.monitor(ws, "API", "https://api.example.org", monitors.Header{Name: "Authorization", Value: "Bearer example"})
	m.Method, m.Body = "POST", strings.Repeat("x", 4096)
	if err := a.Repo.Save(ctx, &m, nil); err != nil {
		b.Fatal(err)
	}
	r := probe.Result{Cert: &probe.Cert{Subject: "CN=api.example.org", NotAfter: time.Unix(a.now, 0).AddDate(1, 0, 0)}}
	r.Code = 200
	for b.Loop() {
		r.At = a.now
		if err := a.Engine.Record(ctx, m, r); err != nil {
			b.Fatal(err)
		}
		a.now += 60
	}
}
