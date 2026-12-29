package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"monitor/internal/alert"
	"monitor/internal/auth"
	"monitor/internal/config"
	"monitor/internal/monitors"
	"monitor/internal/secret"
	"monitor/internal/store"
)

var (
	ctx  = context.Background()
	key1 = bytes.Repeat([]byte{1}, 32)
	key2 = bytes.Repeat([]byte{2}, 32)
)

func box(k []byte) *secret.Box { b, _ := secret.New(k); return b }

func env(kv ...string) func(string) string {
	return func(k string) string {
		for i := 0; i < len(kv); i += 2 {
			if kv[i] == k {
				return kv[i+1]
			}
		}
		return ""
	}
}

const pw = "correct horse battery"

// seed creates a database with one secret of each kind.
func seed(t *testing.T, path string) {
	t.Helper()
	db, err := store.Open(path, box(key1))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := &auth.Auth{DB: db, Box: box(key1), Iterations: 1000}
	h, err := a.HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Tx(ctx, func(tx *sql.Tx) error {
		id, err := a.CreateLocal(tx, "Ada", "ada", h, true)
		if err != nil {
			return err
		}
		_, err = a.CreateWorkspace(tx, "A", id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	m := monitors.Defaults()
	m.Workspace, m.Name, m.URL, m.Headers = 1, "Shop", "https://x.example/", []monitors.Header{{Name: "X-Key", Value: "v1"}}
	m.Method, m.Body = "POST", "payload-v1"
	c := alert.Channel{Workspace: 1, Kind: alert.Slack, Name: "Ops", Config: alert.Config{URL: "https://hooks.slack.com/x"}}
	if err := errors.Join((&monitors.Repo{DB: db, Box: box(key1)}).Save(ctx, &m, nil), (&alert.Channels{DB: db, Box: box(key1)}).Save(ctx, &c)); err != nil {
		t.Fatal(err)
	}
}

// readable reports whether every secret opens with the key.
func readable(path string, key []byte) error {
	db, err := store.Open(path, box(key))
	if err != nil {
		return err
	}
	defer db.Close()
	_, err1 := (&auth.Auth{DB: db, Box: box(key), Iterations: 1000}).Login(ctx, "ada", pw, "198.51.100.7", "")
	m, err2 := (&monitors.Repo{DB: db, Box: box(key)}).Get(ctx, 1, 1, true)
	c, err3 := (&alert.Channels{DB: db, Box: box(key)}).Get(ctx, 1, 1)
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	if m.Headers[0].Value != "v1" || m.Body != "payload-v1" || c.URL != "https://hooks.slack.com/x" {
		return fmt.Errorf("wrong values: %v %v", m.Headers, c)
	}
	return nil
}

func TestRotateKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	seed(t, path)
	b64 := base64.StdEncoding.EncodeToString
	e := env("MONITOR_DB", path, "MONITOR_KEY", b64(key1), "MONITOR_NEW_KEY", b64(key2))

	// Damage one value: rotation must fail and change nothing.
	db, _ := store.Open(path, box(key1))
	var good []byte
	db.W.QueryRow("SELECT config FROM channels").Scan(&good)
	db.W.Exec("UPDATE channels SET config=x'00112233'")
	db.Close()
	if err := rotateKey(ctx, e); err == nil {
		t.Fatal("rotated with a damaged value")
	}
	db, err := store.Open(path, box(key1))
	if err != nil {
		t.Fatal("the old key no longer works:", err)
	}
	db.W.Exec("UPDATE channels SET config=?", good)
	db.Close()
	if err := readable(path, key1); err != nil {
		t.Fatal(err)
	}

	if err := rotateKey(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := readable(path, key2); err != nil {
		t.Error(err)
	}
	if err := readable(path, key1); err != store.ErrWrongKey {
		t.Errorf("old key: %v", err)
	}
	if b, _ := os.ReadFile(path); bytes.Contains(b, good) {
		t.Error("a value encrypted with the old key is still in the file")
	}
}

func TestBackup(t *testing.T) {
	dir := t.TempDir()
	path, copy := filepath.Join(dir, "x.db"), filepath.Join(dir, "copy.db")
	seed(t, path)
	db, _ := store.Open(path, box(key1))
	defer db.Close()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				if _, err := db.W.Exec("INSERT INTO recent VALUES(1,?,zeroblob(960))", i); err != nil {
					t.Error(err)
					return
				}
			}
		}
	}()
	time.Sleep(20 * time.Millisecond)
	err := store.Backup(ctx, path, copy)
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if err := readable(copy, key1); err != nil {
		t.Error(err)
	}
	c, _ := store.Open(copy, box(key1))
	defer c.Close()
	var ok string
	if c.R.QueryRow("PRAGMA integrity_check").Scan(&ok); ok != "ok" {
		t.Error(ok)
	}
	if err := store.Backup(ctx, path, copy); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("existing file: %v", err)
	}
	if err := store.Backup(ctx, filepath.Join(dir, "none.db"), filepath.Join(dir, "y")); err == nil {
		t.Error("backed up a missing database")
	}
}

// TestBackupStreamAndRestore follows the steps in the README.
func TestBackupStreamAndRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x.db")
	b64 := base64.StdEncoding.EncodeToString
	e := env("MONITOR_DB", path, "MONITOR_KEY", b64(key1))
	seed(t, path)
	var copy bytes.Buffer
	for range 2 { // no leftovers stop the second backup
		copy.Reset()
		if err := backup(ctx, e, "-", &copy); err != nil {
			t.Fatal(err)
		}
	}
	change := func() {
		db, err := store.Open(path, box(key1))
		if err != nil {
			t.Fatal(err)
		}
		db.W.Exec("DELETE FROM channels")
		db.Close()
		os.WriteFile(path+"-wal", []byte("stale"), 0o600)
	}
	change()
	for name, bad := range map[string][]byte{"empty": nil, "text": []byte("not a database"), "cut": copy.Bytes()[:copy.Len()/2]} {
		if err := restore(ctx, e, "-", bytes.NewReader(bad)); err == nil {
			t.Errorf("%s: restored", name)
		}
	}
	if err := restore(ctx, env("MONITOR_DB", path, "MONITOR_KEY", b64(key2)), "-", bytes.NewReader(copy.Bytes())); !errors.Is(err, store.ErrWrongKey) {
		t.Errorf("wrong key: %v", err)
	}
	if b, _ := os.ReadFile(path + "-wal"); string(b) != "stale" {
		t.Error("a refused restore touched the database")
	}
	lock, err := lockFile(path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	if err := restore(ctx, e, "-", bytes.NewReader(copy.Bytes())); !errors.Is(err, errInUse) {
		t.Errorf("while the app runs: %v", err)
	}
	lock.Close()
	if err := restore(ctx, e, "-", bytes.NewReader(copy.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := readable(path, key1); err != nil {
		t.Error(err)
	}
	files, _ := os.ReadDir(dir)
	for _, f := range files {
		if n := f.Name(); n != "x.db" && n != "x.db.lock" {
			t.Errorf("%s was left behind", n)
		}
	}
	// Into an empty volume, on a new server.
	e2 := env("MONITOR_DB", filepath.Join(t.TempDir(), "new.db"), "MONITOR_KEY", b64(key1))
	if err := errors.Join(restore(ctx, e2, "-", bytes.NewReader(copy.Bytes())), readable(e2("MONITOR_DB"), key1)); err != nil {
		t.Error(err)
	}
}

func TestSecondProcess(t *testing.T) {
	u, _ := url.Parse("http://localhost")
	cfg := config.Config{URL: u, DB: filepath.Join(t.TempDir(), "x.db"), Key: key1}
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newApp(cfg); !errors.Is(err, errInUse) {
		t.Errorf("second start: %v", err)
	}
	a.close()
	if a, err = newApp(cfg); err != nil {
		t.Fatal("after closing:", err)
	}
	a.close()
	cfg.Key = key2
	if _, err := newApp(cfg); !errors.Is(err, store.ErrWrongKey) {
		t.Errorf("wrong key: %v", err)
	}
}

func TestServeAndHealthcheck(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	e := env("MONITOR_HOST", "localhost", "MONITOR_KEY", base64.StdEncoding.EncodeToString(key1), "MONITOR_DB", filepath.Join(t.TempDir(), "x.db"), "MONITOR_LISTEN", addr)
	if healthcheck(e) == nil {
		t.Fatal("healthy before the start")
	}
	c, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- serve(c, e) }()
	wait(t, "a healthy app", func() bool { return healthcheck(e) == nil })
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("did not stop")
	}
}

func wait(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

type slack struct {
	mu    sync.Mutex
	texts []string
}

func (s *slack) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	s.mu.Lock()
	s.texts = append(s.texts, string(b))
	s.mu.Unlock()
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
}

func (s *slack) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.texts...)
}

// TestEndToEnd drives the app through its pages, as a person would.
func TestEndToEnd(t *testing.T) {
	var broken atomic.Bool
	const payload = "{\n  \"check\": \"příliš & + %\"\n}\n"
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || string(b) != payload || r.ContentLength != int64(len(payload)) {
			t.Error("scheduled or manual check did not send the configured JSON request")
		}
		if broken.Load() {
			w.WriteHeader(503)
		}
	}))
	defer site.Close()
	srv := httptest.NewUnstartedServer(nil)
	u, _ := url.Parse("http://" + srv.Listener.Addr().String())
	cfg := config.Config{URL: u, DB: filepath.Join(t.TempDir(), "x.db"), Key: key1, AllowCIDRs: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}}
	out := &slack{}
	var handler atomic.Value
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.Load().(http.HandlerFunc)(w, r) })
	var a *app
	start := func() (stop func()) {
		var err error
		if a, err = newApp(cfg); err != nil {
			t.Fatal(err)
		}
		a.auth.Iterations = 1000
		a.outbox.Client = &http.Client{Transport: out}
		handler.Store(http.HandlerFunc(a.web.Handler().ServeHTTP))
		c, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { a.background(c); close(done) }()
		return func() { cancel(); <-done; a.close() }
	}
	stop := start()
	srv.Start()
	defer srv.Close()

	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	page := func(resp *http.Response, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: %d\n%.1500s", resp.Request.URL, resp.StatusCode, b)
		}
		return string(b)
	}
	post := func(path string, kv ...string) string {
		v := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			v.Add(kv[i], kv[i+1])
		}
		return page(c.PostForm(srv.URL+path, v))
	}
	get := func(path string) string { return page(c.Get(srv.URL + path)) }

	token, err := a.auth.SetupToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	post("/setup", "token", token, "name", "Ada", "login", "ada", "password", pw, "workspace", "Shop")
	post("/w/1/channels/new", "kind", "1", "name", "Ops", "url", "https://hooks.slack.com/services/x")
	post("/w/1/monitors/new", "name", "Checkout", "url", site.URL, "method", "POST", "every", "3600", "timeout", "5", "expect", "200-299",
		"body", payload, "hn", "Content-Type", "hv", "application/json", "hs", "",
		"threshold", "2", "redirects", "0", "cert_days", "14", "channel", "1")
	state := func(s string) func() bool {
		re := regexp.MustCompile(`<h1>Checkout</h1><span class="st ` + s + `"`)
		return func() bool { return re.MatchString(get("/w/1/monitors/1")) }
	}
	wait(t, "the first result", state("up"))

	broken.Store(true)
	post("/w/1/monitors/1/check")
	wait(t, "the first failure", state("failing"))
	if n := len(out.got()); n != 0 {
		t.Fatalf("%d alerts below the threshold", n)
	}
	post("/w/1/monitors/1/check")
	wait(t, "the incident", state("down"))
	wait(t, "the down alert", func() bool { return len(out.got()) == 1 })

	stop()
	stop = start()
	defer func() { stop() }()
	post("/w/1/monitors/1/check")
	wait(t, "a check after the restart", func() bool { return strings.Contains(get("/w/1/monitors/1"), "Last 4 checks: 3 failed") })
	broken.Store(false)
	post("/w/1/monitors/1/check")
	wait(t, "the recovery", state("up"))
	wait(t, "the recovery alert", func() bool { return len(out.got()) == 2 })
	time.Sleep(50 * time.Millisecond)

	texts := out.got()
	if len(texts) != 2 || !strings.Contains(texts[0], "Checkout is down: Status 503.") || !strings.Contains(texts[1], "Checkout has recovered.") {
		t.Errorf("messages: %v", texts)
	}
	list := get("/w/1/incidents")
	if strings.Count(list, `class="inc"`) != 1 || strings.Count(list, "Delivered") != 2 || !strings.Contains(list, "Recovered in ") {
		t.Errorf("incidents page:\n%s", list)
	}
}
