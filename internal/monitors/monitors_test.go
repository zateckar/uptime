package monitors

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"monitor/internal/secret"
	"monitor/internal/store"
)

var ctx = context.Background()

func setup(t *testing.T) (*Repo, string) {
	t.Helper()
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	path := filepath.Join(t.TempDir(), "x.db")
	db, err := store.Open(path, box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.W.Exec("INSERT INTO workspaces VALUES(1,'A',0),(2,'B',0); INSERT INTO channels(id,workspace_id,kind,name) VALUES(1,1,1,'a'),(2,2,1,'b')"); err != nil {
		t.Fatal(err)
	}
	return &Repo{DB: db, Box: box}, path
}

func sample() Monitor {
	m := Defaults()
	m.Workspace, m.Name, m.URL = 1, "Shop", "https://shop.example.com/"
	return m
}

func TestValidate(t *testing.T) {
	ok := sample()
	ok.Expect, ok.Headers = "200-299, 404", []Header{{"Authorization", "Bearer x"}}
	if e := Validate(&ok); len(e) != 0 {
		t.Fatalf("valid monitor: %v", e)
	}
	for name, tc := range map[string]struct {
		field string
		edit  func(*Monitor)
	}{
		"no name":        {"name", func(m *Monitor) { m.Name = " " }},
		"ftp":            {"url", func(m *Monitor) { m.URL = "ftp://x" }},
		"no host":        {"url", func(m *Monitor) { m.URL = "http://" }},
		"credentials":    {"url", func(m *Monitor) { m.URL = "https://user:pw@x" }},
		"port":           {"url", func(m *Monitor) { m.URL = "https://x:70000" }},
		"method":         {"method", func(m *Monitor) { m.Method = "TRACE" }},
		"fast":           {"every", func(m *Monitor) { m.Every = 29 }},
		"timeout":        {"timeout", func(m *Monitor) { m.Timeout = 61 }},
		"slow timeout":   {"timeout", func(m *Monitor) { m.Every, m.Timeout = 30, 30 }},
		"expect order":   {"expect", func(m *Monitor) { m.Expect = "299-200" }},
		"expect low":     {"expect", func(m *Monitor) { m.Expect = "99" }},
		"expect empty":   {"expect", func(m *Monitor) { m.Expect = "" }},
		"header space":   {"headers", func(m *Monitor) { m.Headers = []Header{{"X Y", "1"}} }},
		"header newline": {"headers", func(m *Monitor) { m.Headers = []Header{{"X", "1\nY: 2"}} }},
		"header host":    {"headers", func(m *Monitor) { m.Headers = []Header{{"Host", "x"}} }},
		"header length":  {"headers", func(m *Monitor) { m.Headers = []Header{{"content-length", "1"}} }},
		"header te":      {"headers", func(m *Monitor) { m.Headers = []Header{{"Transfer-Encoding", "x"}} }},
		"header conn":    {"headers", func(m *Monitor) { m.Headers = []Header{{"Connection", "x"}} }},
		"header twice":   {"headers", func(m *Monitor) { m.Headers = []Header{{"A", "1"}, {"a", "2"}} }},
	} {
		m := sample()
		tc.edit(&m)
		if e := Validate(&m); e[tc.field] == "" {
			t.Errorf("%s: no error for %s: %v", name, tc.field, e)
		}
	}
}

func TestValidateIDN(t *testing.T) {
	m := sample()
	m.URL = "https://müller.example"
	if e := Validate(&m); e["url"] != "Use the encoded form of this name, starting with xn--." {
		t.Errorf("got %q", e["url"])
	}
}

func TestValidateHeadKeyword(t *testing.T) {
	m := sample()
	m.Method, m.Keyword = "HEAD", "ok"
	if e := Validate(&m); e["keyword"] != "HEAD responses have no body. Use GET to check for text." {
		t.Errorf("got %q", e["keyword"])
	}
}

func TestStatusOK(t *testing.T) {
	for code, want := range map[int]bool{199: false, 200: true, 299: true, 300: false, 404: true} {
		if StatusOK("200-299,404", code) != want {
			t.Errorf("%d: want %v", code, want)
		}
	}
}

func TestHeadersEncryptedAndKept(t *testing.T) {
	r, path := setup(t)
	m := sample()
	m.Headers = []Header{{"Authorization", "s3cret-value"}, {"X-Two", "two"}}
	if err := r.Save(ctx, &m, nil); err != nil {
		t.Fatal(err)
	}
	r.DB.W.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	b, _ := os.ReadFile(path)
	if bytes.Contains(b, []byte("s3cret-value")) || !bytes.Contains(b, []byte("Authorization")) {
		t.Error("header value is stored in plain text, or its name is missing")
	}
	if g, _ := r.Get(ctx, 1, m.ID, false); g.Headers[0].Value != "" {
		t.Error("Get returned a secret that was not asked for")
	}
	m.Headers = nil
	if err := r.Save(ctx, &m, []string{"authorization"}); err != nil {
		t.Fatal(err)
	}
	g, err := r.Get(ctx, 1, m.ID, true)
	if err != nil || len(g.Headers) != 1 || g.Headers[0] != (Header{"Authorization", "s3cret-value"}) {
		t.Errorf("after keep: %+v, %v", g.Headers, err)
	}
}

func TestStoredHeaderStaysWithItsSite(t *testing.T) {
	r, _ := setup(t)
	m := sample()
	m.Headers = []Header{{"Authorization", "s3cret"}}
	r.Save(ctx, &m, nil)
	for _, u := range []string{"https://evil.example.net/", "http://shop.example.com/", "https://shop.example.com:8443/"} {
		e := m
		e.URL, e.Headers = u, nil
		if err := r.Save(ctx, &e, []string{"Authorization"}); !errors.Is(err, ErrReenter) {
			t.Errorf("%s: %v", u, err)
		}
	}
	e := m
	e.URL, e.Headers = "https://shop.example.com:443/other", nil
	if err := r.Save(ctx, &e, []string{"Authorization"}); err != nil {
		t.Errorf("same site: %v", err)
	}
}

func TestWorkspaceBoundaries(t *testing.T) {
	r, _ := setup(t)
	m := sample()
	m.Channels = []int64{1}
	if err := r.Save(ctx, &m, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Get(ctx, 2, m.ID, false); !errors.Is(err, ErrNotFound) {
		t.Errorf("read from another workspace: %v", err)
	}
	if err := r.Delete(ctx, 2, m.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted from another workspace: %v", err)
	}
	other := m
	other.Workspace = 2
	if err := r.Save(ctx, &other, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("saved from another workspace: %v", err)
	}
	m.Channels = []int64{2}
	if err := r.Save(ctx, &m, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("used a channel of another workspace: %v", err)
	}
	if m.Revision != 1 {
		t.Fatal("rolled back edit changed the revision")
	}
	m.ID, m.Revision = 0, 0
	if err := r.Save(ctx, &m, nil); !errors.Is(err, ErrNotFound) || m.ID != 0 || m.Revision != 0 {
		t.Fatal("rolled back insert assigned an ID or revision", m.ID, m.Revision, err)
	}
}

func TestEditDuringOutage(t *testing.T) {
	r, _ := setup(t)
	open := func() (n int) {
		r.DB.R.QueryRow("SELECT count(*) FROM outages WHERE ended IS NULL").Scan(&n)
		return
	}
	for name, tc := range map[string]struct {
		edit func(*Monitor)
		want int
	}{
		"name":    {func(m *Monitor) { m.Name = "New" }, 1},
		"channel": {func(m *Monitor) { m.Channels = []int64{1} }, 1},
		"url":     {func(m *Monitor) { m.URL = "https://other.example.com/" }, 0},
		"expect":  {func(m *Monitor) { m.Expect = "503" }, 0},
		"header":  {func(m *Monitor) { m.Headers = []Header{{"A", "b"}} }, 0},
		"body":    {func(m *Monitor) { m.Body = "changed" }, 0},
	} {
		m := sample()
		m.Method = "POST"
		r.Save(ctx, &m, nil)
		r.DB.W.Exec("INSERT INTO outages(monitor_id,started,opened,fails,code) VALUES(?,1,1,3,503)", m.ID)
		tc.edit(&m)
		if err := r.Save(ctx, &m, nil); err != nil {
			t.Fatal(err)
		}
		if got := open(); got != tc.want {
			t.Errorf("%s: %d open outages, want %d", name, got, tc.want)
		}
		r.DB.W.Exec("DELETE FROM outages")
	}
}

func TestEditRefreshTarget(t *testing.T) {
	r, _ := setup(t)
	m := sample()
	if err := r.Save(ctx, &m, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := r.DB.W.Exec(`UPDATE monitors SET domain='example.com';
		INSERT INTO refreshes VALUES(1,'dns',10,1);
		INSERT INTO dns(monitor_id,checked,changed,ms) VALUES(1,1,1,1);
		INSERT INTO certificates(monitor_id,seen) VALUES(1,1)`); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		url  string
		want int
	}{
		{"https://shop.example.com/health", 4},
		{"https://shop.example.com:8443/", 3},
		{"https://another.example.net/", 0},
	} {
		m.URL = tc.url
		if err := r.Save(ctx, &m, nil); err != nil {
			t.Fatal(err)
		}
		var count int
		err := r.DB.R.QueryRow(`SELECT (SELECT count(*) FROM dns)+(SELECT count(*) FROM refreshes)+
			(SELECT count(*) FROM certificates)+(SELECT count(domain) FROM monitors)`).Scan(&count)
		if err != nil || count != tc.want {
			t.Fatal(tc.url, count, err)
		}
	}
}

func TestDeleteKeepsHistory(t *testing.T) {
	r, _ := setup(t)
	m := sample()
	m.Headers, m.Channels = []Header{{"A", "b"}}, []int64{1}
	r.Save(ctx, &m, nil)
	for _, q := range []string{
		"INSERT INTO outages(monitor_id,started,opened,fails,code) VALUES(1,1,1,3,503)",
		"INSERT INTO alerts(monitor_id,channel_id,outage_id,kind,created) VALUES(1,1,1,1,1)",
		"INSERT INTO recent VALUES(1,1,x'00')", "INSERT INTO trend VALUES(1,1,1,1,0,NULL)",
		"INSERT INTO certificates(monitor_id,seen) VALUES(1,1)", "INSERT INTO dns(monitor_id,checked,changed,ms) VALUES(1,1,1,1)",
	} {
		if _, err := r.DB.W.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Delete(ctx, 1, m.ID); err != nil {
		t.Fatal(err)
	}
	for table, want := range map[string]int{"monitors": 1, "outages": 1, "alerts": 1, "monitor_headers": 0, "monitor_channels": 0, "recent": 0, "trend": 0, "certificates": 0, "dns": 0, "outages WHERE ended IS NULL": 0} {
		var n int
		r.DB.R.QueryRow("SELECT count(*) FROM " + table).Scan(&n)
		if n != want {
			t.Errorf("%s: %d rows, want %d", table, n, want)
		}
	}
	if l, _ := r.List(ctx, 1, 0); len(l) != 0 {
		t.Error("a deleted monitor is listed")
	}
}
