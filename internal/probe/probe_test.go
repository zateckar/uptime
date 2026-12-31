package probe

import (
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"monitor/internal/check"
	"monitor/internal/monitors"
)

var ctx = context.Background()

func TestPermit(t *testing.T) {
	var p Policy
	for _, s := range []string{"127.0.0.1", "::1", "10.0.0.1", "172.16.0.1", "192.168.0.1", "100.64.0.1", "169.254.1.1", "fe80::1", "fc00::1",
		"0.0.0.0", "::", "224.0.0.1", "255.255.255.255", "::ffff:10.0.0.1", "64:ff9b::a00:1", "::ffff:0:a00:1", "2002:a00:1::1", "fe80::1%eth0"} {
		if p.Permit(netip.MustParseAddr(s)) {
			t.Errorf("%s is permitted", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1", "64:ff9b::101:101"} {
		if !p.Permit(netip.MustParseAddr(s)) {
			t.Errorf("%s is refused", s)
		}
	}
	if !(Policy{prefixes("10.0.0.0/8")}).Permit(netip.MustParseAddr("10.0.0.1")) {
		t.Error("an allowed range is refused")
	}
	all := Policy{prefixes("0.0.0.0/0", "::/0")}
	for _, s := range []string{"169.254.169.254", "fd00:ec2::254", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"} {
		if all.Permit(netip.MustParseAddr(s)) {
			t.Errorf("metadata address %s is permitted", s)
		}
	}
}

// local returns a prober that may contact test servers and sends every name to 127.0.0.1.
func local(roots *x509.CertPool) *Prober {
	return &Prober{Policy: Policy{prefixes("127.0.0.0/8")}, Roots: roots,
		Lookup: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}
}

func mon(url string) monitors.Monitor {
	m := monitors.Defaults()
	m.URL, m.Timeout, m.Redirects = url, 5, 5
	return m
}

func serve(t *testing.T, h http.HandlerFunc) *httptest.Server {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s
}

func port(s *httptest.Server) string { u, _ := url.Parse(s.URL); return u.Port() }

func want(t *testing.T, name string, r Result, code uint16) {
	t.Helper()
	if r.Code != code {
		t.Errorf("%s: got %q (%#x), want %q (%#x)", name, check.Reason(r.Code), r.Code, check.Reason(code), code)
	}
}

func TestPhases(t *testing.T) {
	var proto atomic.Value
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto.Store(r.Proto)
		time.Sleep(60 * time.Millisecond)
		io.WriteString(w, "a")
		w.(http.Flusher).Flush()
		time.Sleep(40 * time.Millisecond)
		io.WriteString(w, "b")
	}))
	s.EnableHTTP2 = true
	s.StartTLS()
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	r := local(roots).Do(ctx, mon("https://example.com:"+port(s)))
	want(t, "phases", r, 200)
	if v := r.Phases[check.TTFB]; v < 55 || v > 150 {
		t.Errorf("TTFB %d ms", v)
	}
	if v := r.Phases[check.Download]; v < 35 || v > 120 {
		t.Errorf("download %d ms", v)
	}
	if proto.Load() != "HTTP/2.0" || r.Cert == nil || r.Cert.Protocol != "TLS 1.3" || r.Cert.Error != "" {
		t.Errorf("proto %v, cert %+v", proto.Load(), r.Cert)
	}
}

func TestFreshJSONBody(t *testing.T) {
	var requests atomic.Int32
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"revision":%d}`, requests.Add(1))
	})
	p := local(nil)
	m := mon(s.URL)
	for i := 1; i <= 2; i++ {
		m.Keyword = fmt.Sprintf(`{"revision":%d}`, i)
		r := p.Do(ctx, m)
		want(t, "fresh JSON", r, 200)
		t.Logf("response %d, download %d ms", i, r.Phases[check.Download])
	}
}

func TestBadCertificates(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "old"}, DNSNames: []string{"example.com"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(-24 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	old, _ := x509.ParseCertificate(der)
	oldRoots, none := x509.NewCertPool(), x509.NewCertPool()
	oldRoots.AddCert(old)

	var hits atomic.Int32
	h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) })
	good := httptest.NewUnstartedServer(h)
	good.Config.ErrorLog = nil
	good.StartTLS()
	defer good.Close()
	goodRoots := x509.NewCertPool()
	goodRoots.AddCert(good.Certificate())
	expired := httptest.NewUnstartedServer(h)
	expired.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	expired.StartTLS()
	defer expired.Close()

	for name, tc := range map[string]struct {
		roots      *x509.CertPool
		url, error string
	}{
		"untrusted":  {none, "https://example.com:" + port(good), "Issuer is not trusted"},
		"expired":    {oldRoots, "https://example.com:" + port(expired), "Expired or not yet valid"},
		"wrong name": {goodRoots, "https://other.test:" + port(good), "Issued for a different name"},
	} {
		r := local(tc.roots).Do(ctx, mon(tc.url))
		want(t, name, r, check.Failed|check.CodeTLS)
		if r.Cert == nil || r.Cert.Error != tc.error {
			t.Errorf("%s: cert %+v", name, r.Cert)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests were sent despite bad certificates", hits.Load())
	}
}

func TestTimeout(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	m := mon("http://" + l.Addr().String())
	m.Timeout = 1
	start := time.Now()
	want(t, "silent server", local(nil).Do(ctx, m), check.Failed|check.CodeTimeout)
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("took %v", d)
	}
}

func TestAddresses(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {})
	v6, lo, public := netip.MustParseAddr("2606:4700::1"), netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("1.1.1.1")
	var lookups, dials int
	p := local(nil)
	answer := []netip.Addr{v6, lo}
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) { lookups++; return answer, nil }
	p.Dial = func(c context.Context, n, a string) (net.Conn, error) {
		dials++
		if strings.HasPrefix(a, "[") {
			return nil, errors.New("network is unreachable")
		}
		return (&net.Dialer{}).DialContext(c, n, a)
	}
	want(t, "IPv6 unreachable", p.Do(ctx, mon("http://example.com:"+port(s))), 200)
	if lookups != 1 || dials != 2 {
		t.Errorf("%d lookups, %d dials", lookups, dials)
	}

	dials, answer = 0, []netip.Addr{public, netip.MustParseAddr("10.0.0.1")}
	want(t, "mixed", p.Do(ctx, mon("http://example.com")), check.Failed|check.CodeBlocked)
	if dials != 0 {
		t.Error("dialled although one address is not allowed")
	}
	want(t, "literal", (&Prober{}).Do(ctx, mon(s.URL)), check.Failed|check.CodeBlocked)
	for _, u := range []string{"http://2130706433/", "http://0x7f.1/", "http://127.1/"} { // other spellings of 127.0.0.1
		if r := (&Prober{Lookup: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{lo}, nil }}).Do(ctx, mon(u)); r.OK() {
			t.Errorf("%s was contacted", u)
		}
	}
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, errors.New("no such host") }
	want(t, "dns", p.Do(ctx, mon("http://nope.example")), check.Failed|check.CodeDNS)
}

func TestConnectionRefused(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	want(t, "refused", local(nil).Do(ctx, mon("http://"+addr)), check.Failed|check.CodeConnect)
}

func TestRedirectTime(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			time.Sleep(50 * time.Millisecond)
			http.Redirect(w, r, "/end", 302)
		}
	})
	r := local(nil).Do(ctx, mon(s.URL))
	want(t, "redirect", r, 200)
	if v := r.Phases[check.Redirects]; v < 45 || v > 150 {
		t.Errorf("redirects %d ms", v)
	}
	if v := r.Phases[check.TTFB]; v > 40 {
		t.Errorf("TTFB of the final hop %d ms", v)
	}
}

func TestRedirectDropsHeaders(t *testing.T) {
	var got atomic.Value
	end := func(w http.ResponseWriter, r *http.Request) { got.Store(r.Header.Get("X-Secret")) }
	other := serve(t, end)
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/end", 302)
		case "/port":
			http.Redirect(w, r, other.URL, 302)
		case "/host":
			http.Redirect(w, r, "http://other.test:"+port(other), 302)
		default:
			end(w, r)
		}
	})
	for path, header := range map[string]string{"/same": "v", "/port": "", "/host": ""} {
		got.Store("unset")
		m := mon("http://example.com:" + port(s) + path)
		m.Headers = []monitors.Header{{Name: "X-Secret", Value: "v"}}
		want(t, path, local(nil).Do(ctx, m), 200)
		if got.Load() != header {
			t.Errorf("%s: header %q, want %q", path, got.Load(), header)
		}
	}
}

func TestSecretRedirectScope(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/ok", 302)
		case "/ok":
			w.WriteHeader(200)
		default:
			t.Error("out-of-scope redirect")
		}
	}))
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	host := "example.com:" + port(s)
	m := mon("https://" + host + "/start")
	m.SecretRules = []string{host + "\n/start"}
	want(t, "path restriction", local(roots).Do(ctx, m), check.Failed|check.CodeRedirect)
	m.SecretRules = []string{host}
	want(t, "approved redirect", local(roots).Do(ctx, m), 200)
}

func TestRedirectRefused(t *testing.T) {
	to := ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Location", to); w.WriteHeader(302) }))
	defer s.Close()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	base := "https://example.com:" + port(s)
	for target, code := range map[string]uint16{
		"http://example.com/": check.CodeRedirect, "ftp://example.com/": check.CodeRedirect, "https://u:p@example.com/": check.CodeRedirect,
		"https://example.com:99999/": check.CodeRedirect, "https://example.com:0/": check.CodeRedirect,
		base + "/again": check.CodeRedirect, "https://10.0.0.1/": check.CodeBlocked, "https://[::1]/": check.CodeBlocked,
	} {
		to = target
		want(t, target, local(roots).Do(ctx, mon(base)), check.Failed|code)
	}
}

func TestRedirectsOffAndMethods(t *testing.T) {
	var method atomic.Value
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		var code int
		if n, _ := fmt.Sscanf(r.URL.Path, "/%d", &code); n == 1 {
			w.Header().Set("Location", "/end")
			w.WriteHeader(code)
			return
		}
		method.Store(r.Method)
	})
	m := monitors.Defaults()
	m.URL = s.URL + "/302"
	want(t, "off", local(nil).Do(ctx, m), check.Failed|302)
	m.Expect = "302"
	want(t, "off, expected", local(nil).Do(ctx, m), 302)
	for code, after := range map[int]string{301: "GET", 302: "GET", 303: "GET", 307: "POST", 308: "POST"} {
		m := mon(fmt.Sprintf("%s/%d", s.URL, code))
		m.Method = "POST"
		want(t, "method", local(nil).Do(ctx, m), 200)
		if method.Load() != after {
			t.Errorf("%d: %v, want %s", code, method.Load(), after)
		}
	}
}

func TestRequestBodyRedirects(t *testing.T) {
	const payload = "first\nsecond\n"
	other := serve(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("followed a cross-origin redirect requiring a body")
	})
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		var code int
		if _, err := fmt.Sscanf(r.URL.Path, "/%d", &code); err == nil {
			to := "/end"
			if r.URL.RawQuery == "other" {
				to = other.URL
			}
			http.Redirect(w, r, to, code)
			return
		}
		switch r.Method {
		case "GET":
			if len(got) != 0 || r.Header.Get("Content-Type") != "" {
				t.Error("redirected GET kept the request content")
			}
		case "PATCH":
			if string(got) != payload || r.Header.Get("Content-Type") != "text/plain" {
				t.Error("missing replay of request content")
			}
		default:
			t.Error(r.Method)
		}
	})
	m := mon(s.URL)
	m.Method, m.Body = "PATCH", payload
	m.Headers = []monitors.Header{{Name: "Content-Type", Value: "text/plain"}}
	for _, status := range []string{"301", "302", "303", "307", "308"} {
		m.URL = s.URL + "/" + status
		want(t, status, local(nil).Do(ctx, m), 200)
		if status == "307" || status == "308" {
			m.URL += "?other"
			want(t, status, local(nil).Do(ctx, m), check.Failed|check.CodeRedirect)
		}
	}
}

func TestAssertions(t *testing.T) {
	s := serve(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gzip":
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, "all systems ready")
			z.Close()
		case "/large":
			w.Write(make([]byte, maxBody))
			io.WriteString(w, "ready")
		case "/503":
			w.WriteHeader(503)
		case "/cut":
			w.Header().Set("Content-Length", "100")
			io.WriteString(w, "ready")
		default:
			io.WriteString(w, "all systems ready")
		}
	})
	for path, code := range map[string]uint16{"/": 200, "/gzip": 200, "/large": check.Failed | check.CodeKeyword, "/503": check.Failed | 503, "/cut": check.Failed | check.CodeProtocol} {
		m := mon(s.URL + path)
		m.Keyword = "ready"
		want(t, path, local(nil).Do(ctx, m), code)
	}
	m := mon(s.URL)
	m.Keyword = "Ready"
	want(t, "case", local(nil).Do(ctx, m), check.Failed|check.CodeKeyword)
}
