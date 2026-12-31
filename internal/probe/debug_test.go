package probe

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"monitor/internal/check"
	"monitor/internal/monitors"
)

func TestDebugTrace(t *testing.T) {
	var logs bytes.Buffer
	p := local(nil)
	p.Debug = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	server := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.Header().Set("Location", "/secret-path?token=secret-token")
			w.WriteHeader(303)
			return
		}
		w.Header().Set("Set-Cookie", "secret-cookie")
		w.Header().Set("X-Cache", "HIT")
		w.Header().Set("Age", "42")
		w.Header().Set("CF-Cache-Status", "secret-header")
		w.Write([]byte("secret-response"))
	})
	m := mon("http://site.example:" + port(server) + "/secret-first?secret-query")
	m.ID, m.Workspace, m.Method, m.Body = 12, 7, "POST", "secret-body"
	m.Headers = []monitors.Header{{Name: "Authorization", Value: "Bearer secret-key"}}
	m.Keyword = "secret-response"
	m.SecretValues = []string{"secret-key", "secret-token", "secret-body", "secret-response"}
	want(t, "redirect", p.Do(ctx, m), 200)
	p.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("secret-error") }
	want(t, "failed", p.Do(ctx, m), check.Failed|check.CodeConnect)
	for _, v := range append(m.SecretValues, "secret-error") {
		if strings.Contains(logs.String(), v) {
			t.Fatal("private data in debug log")
		}
	}
	for _, part := range []string{"secret-first?secret-query", "secret-cookie", "secret-header", "secret-path?token=[REDACTED]", "Bearer [REDACTED]", `"body":"[REDACTED]"`, "User-Agent", "Content-Length"} {
		if !strings.Contains(logs.String(), part) {
			t.Errorf("missing %s", part)
		}
	}
	var events []string
	for _, line := range bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n")) {
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event["monitor"] != float64(12) || event["workspace"] != float64(7) {
			t.Fatal(event)
		}
		msg := event["msg"].(string)
		if msg == "request" || msg == "response" || msg == "request.failed" || msg == "check.complete" {
			events = append(events, msg)
		}
		if msg == "response" && event["status"] == float64(200) {
			if event["hop"] != float64(1) || event["body_bytes"] != float64(15) || event["age_s"] != float64(42) || event["X-Cache"] != "HIT" {
				t.Fatal(event)
			}
		}
	}
	if strings.Join(events, " ") != "request response request response check.complete request request.failed check.complete" {
		t.Fatal(events)
	}
	for _, part := range []string{`"download_us":`, `"ttfb_us":`, `"tcp_us":`, `"check":2`, `"ok":false`, `"method":"GET"`, `"status":303`} {
		if !strings.Contains(logs.String(), part) {
			t.Errorf("missing %s", part)
		}
	}
}

func TestDebugDNS(t *testing.T) {
	addr, _ := testResolver(t, []byte{127, 0, 0, 1}, nil)
	var logs bytes.Buffer
	p := local(nil)
	p.Lookup = nil
	p.Debug = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p.dnsDial = func(c context.Context, n, s string) (net.Conn, error) { return (&net.Dialer{}).DialContext(c, n, addr) }
	server := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	m := mon("http://site.example.:" + port(server))
	r := p.Do(ctx, m)
	want(t, "first", r, 204)
	m.SkipAAAA = r.SkipAAAA
	want(t, "second", p.Do(ctx, m), 204)
	for _, part := range []string{`"skip_aaaa":true`, `"type":"A"`, `"type":"AAAA"`, `"resolver":"system"`, `"lookup_us":`, `"addresses":["127.0.0.1"]`, `"suppress_aaaa":true`} {
		if !strings.Contains(logs.String(), part) {
			t.Errorf("missing %s: %s", part, logs.String())
		}
	}
}

func TestRedactEscaped(t *testing.T) {
	hide := redactor([]string{"abc", "abc+&\" xyz"})
	for _, v := range []string{`abc+&" xyz`, `abc%2B%26%22+xyz`, `abc+&%22%20xyz`, `abc+\u0026\" xyz`} {
		if got := hide("public " + v); got != "public [REDACTED]" {
			t.Error(got)
		}
	}
}

func TestDebugHTTPS(t *testing.T) {
	var logs bytes.Buffer
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Write([]byte("public response: private+key"))
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	p := local(roots)
	p.Debug = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	m := mon("https://example.com:" + port(s) + "/test?token=private%2Bkey")
	m.SecretValues = []string{"private+key"}
	m.Headers = []monitors.Header{{Name: "Authorization", Value: "Bearer private+key"}, {Name: "X-Test", Value: "public header"}}
	m.Method, m.Body = "POST", "public request: private+key"
	want(t, "https", p.Do(ctx, m), 200)
	if strings.Contains(logs.String(), "private") {
		t.Fatal("secret leaked")
	}
	for _, part := range []string{`"first_record_us":`, `"verify_us":`, `"resumed":false`, "public header", "public request: [REDACTED]", "public response: [REDACTED]", "/test?token=[REDACTED]", `"X-Echo":["Bearer [REDACTED]"]`} {
		if !strings.Contains(logs.String(), part) {
			t.Errorf("missing %s", part)
		}
	}
}
