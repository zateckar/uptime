package enrich

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"monitor/internal/monitors"
	"monitor/internal/secret"
	"monitor/internal/store"
)

var ctx = context.Background()

type fixture struct {
	*Enricher
	t   *testing.T
	now int64
}

func setup(t *testing.T) *fixture {
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	db, err := store.Open(filepath.Join(t.TempDir(), "x.db"), box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	f := &fixture{t: t, now: 1_800_000_000}
	f.Enricher = &Enricher{DB: db, Now: func() time.Time { return time.Unix(f.now, 0) }}
	db.W.Exec("INSERT INTO workspaces VALUES(1,'A',0)")
	return f
}

func (f *fixture) add(url string) monitors.Monitor {
	f.t.Helper()
	m := monitors.Defaults()
	m.Workspace, m.Name, m.URL = 1, url, url
	if err := (&monitors.Repo{DB: f.DB}).Save(ctx, &m, nil); err != nil {
		f.t.Fatal(err)
	}
	return m
}

// dnsServer answers over UDP from a table of "name/type" to raw record data.
type dnsServer struct {
	mu       sync.Mutex
	recs     map[string][][]byte
	code     byte
	failType uint16
	addr     string
}

func encodeName(n string) (b []byte) {
	for _, l := range strings.Split(strings.TrimSuffix(n, "."), ".") {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0)
}

func startDNS(t *testing.T) *dnsServer {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	s := &dnsServer{addr: pc.LocalAddr().String()}
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			i, name := 12, ""
			for q[i] != 0 {
				name += string(q[i+1:i+1+int(q[i])]) + "."
				i += 1 + int(q[i])
			}
			typ := binary.BigEndian.Uint16(q[i+1:])
			end := i + 5
			s.mu.Lock()
			rs, code := s.recs[fmt.Sprintf("%s/%d", name, typ)], s.code
			if typ == s.failType {
				code, rs = 2, nil
			}
			s.mu.Unlock()
			r := append([]byte{q[0], q[1], 0x81, 0x80 | code, 0, 1, 0, byte(len(rs)), 0, 0, 0, 0}, q[12:end]...)
			for _, d := range rs {
				r = append(r, 0xc0, 12, byte(typ>>8), byte(typ), 0, 1, 0, 0, 0, 60, byte(len(d)>>8), byte(len(d)))
				r = append(r, d...)
			}
			pc.WriteTo(r, from)
		}
	}()
	return s
}

func TestDNSRefreshSchedule(t *testing.T) {
	f := setup(t)
	srv := startDNS(t)
	f.Resolver = srv.resolver()
	m := f.add("https://a.example.com/")
	run := func() *DNSInfo {
		t.Helper()
		if err := f.refreshDNS(ctx); err != nil {
			t.Fatal(err)
		}
		d, err := LoadDNS(ctx, f.DB, m.ID)
		if err != nil || d == nil {
			t.Fatal(d, err)
		}
		return d
	}
	srv.set(0, map[string][][]byte{"a.example.com./1": {{192, 0, 2, 1}}})
	first := f.now
	if d := run(); d.Succeeded != first || len(d.Records) != 1 {
		t.Fatal(d)
	}
	f.now += 86399
	if d := run(); d.Checked != first {
		t.Fatal("early refresh", d)
	}
	f.now++
	srv.set(0, map[string][][]byte{"a.example.com./1": {{192, 0, 2, 2}}})
	srv.mu.Lock()
	srv.failType = 16
	srv.mu.Unlock()
	if d := run(); d.Checked != f.now || d.Succeeded != first || !strings.Contains(d.Error, "TXT") || d.Records[0].Value != "192.0.2.1" {
		t.Fatal(d)
	}
	srv.mu.Lock()
	srv.failType = 0
	srv.mu.Unlock()
	f.now += 299
	if d := run(); d.Checked != f.now-299 {
		t.Fatal("early retry", d)
	}
	f.now++
	if d := run(); d.Succeeded != f.now || d.Error != "" || d.Records[0].Value != "192.0.2.2" {
		t.Fatal(d)
	}
	f.now++
	srv.set(3, nil)
	if ok, err := f.Request(ctx, m, "dns"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if d := run(); d.Checked != f.now || d.Succeeded != f.now-1 || d.Error == "" {
		t.Fatal(d)
	}
	if ok, err := f.Request(ctx, m, "dns"); ok || err != nil {
		t.Fatal(ok, err)
	}
}

func TestManualDomainRefresh(t *testing.T) {
	f := setup(t)
	r := startRDAP(f)
	m := f.add("https://a.example.co.uk/")
	other := f.add("https://b.example.co.uk/")
	first := f.domain(m)
	f.now++
	requests := make(chan bool, 12)
	for range cap(requests) {
		go func() {
			ok, err := f.Request(ctx, m, "domain")
			if err != nil {
				t.Error(err)
			}
			requests <- ok
		}()
	}
	accepted := 0
	for range cap(requests) {
		if <-requests {
			accepted++
		}
	}
	if accepted != 1 {
		t.Fatalf("queued %d", accepted)
	}
	if ok, err := f.Request(ctx, other, "domain"); ok || err != nil {
		t.Fatal("shared domain accepted twice", ok, err)
	}
	if state, err := f.Refreshes(ctx, other.ID); err != nil || !state["domain"].Pending {
		t.Fatal(state, err)
	}
	r.down = true
	if d := f.domain(m); d.Error == "" || d.Checked != first.Checked || d.Name != first.Name {
		t.Fatal(d)
	}
	f.now += 299
	if ok, err := f.Request(ctx, m, "domain"); ok || err != nil {
		t.Fatal(ok, err)
	}
	r.down = false
	f.now++
	if ok, err := f.Request(ctx, m, "domain"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if d := f.domain(m); d.Error != "" || d.Checked != f.now {
		t.Fatal(d)
	}
	if n := len(r.asked); n != 4 {
		t.Fatal(r.asked)
	}
	if _, err := f.DB.W.Exec("UPDATE meta SET v=? WHERE k='rdap'", fmt.Sprintf(`{"At":%d,"TLD":{}}`, f.now)); err != nil {
		t.Fatal(err)
	}
	f.now += 86400
	if d := f.domain(m); d.Name != first.Name || d.Error != noRDAP || d.Registrar != first.Registrar {
		t.Fatal(d)
	}
}

func TestWorkerWakeAndRestart(t *testing.T) {
	f := setup(t)
	reg := startRDAP(f)
	srv := startDNS(t)
	f.Resolver = srv.resolver()
	srv.set(0, map[string][][]byte{"example.co.uk./1": {{192, 0, 2, 1}}})
	m := f.add("https://example.co.uk/")
	f.domain(m)
	if err := f.refreshDNS(ctx); err != nil {
		t.Fatal(err)
	}
	f.now++
	// A request queued before shutdown must be picked up on startup.
	if ok, err := f.Request(ctx, m, "domain"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	worker := &Enricher{DB: f.DB, Client: f.Client, BootstrapURL: f.BootstrapURL, Resolver: f.Resolver, Now: f.Now}
	run, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- worker.Run(run) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	wait := func(kind string) {
		t.Helper()
		stop := time.Now().Add(5 * time.Second)
		for time.Now().Before(stop) {
			state, err := worker.Refreshes(ctx, m.ID)
			if err != nil {
				t.Fatal(err)
			}
			if r, ok := state[kind]; ok && !r.Pending {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal(kind, "request still pending")
	}
	wait("domain")
	reg.mu.Lock()
	n := len(reg.asked)
	reg.mu.Unlock()
	if n != 2 {
		t.Fatal("registry queries", n)
	}
	// A running worker should wake without waiting for the minute timer.
	if ok, err := worker.Request(ctx, m, "dns"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	wait("dns")
	if d, err := LoadDNS(ctx, f.DB, m.ID); err != nil || d == nil || d.Succeeded != f.now {
		t.Fatal(d, err)
	}
}

func (s *dnsServer) resolver() *net.Resolver {
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", s.addr)
	}}
}

func (s *dnsServer) set(code byte, recs map[string][][]byte) {
	s.mu.Lock()
	s.code, s.recs = code, recs
	s.mu.Unlock()
}

func TestDNS(t *testing.T) {
	f := setup(t)
	srv := startDNS(t)
	f.Resolver = srv.resolver()
	m := f.add("https://shop.example.com/x")
	a, b := []byte{192, 0, 2, 1}, []byte{192, 0, 2, 2}
	mx := append([]byte{0, 10}, encodeName("mail.example.com")...)
	recs := func(as ...[]byte) map[string][][]byte {
		return map[string][][]byte{"shop.example.com./1": as, "shop.example.com./15": {mx}, "shop.example.com./2": {encodeName("ns1.example.com")},
			"shop.example.com./16": {append([]byte{9}, "v=spf1 ~a"...)}}
	}
	load := func() *DNSInfo {
		t.Helper()
		if err := f.DNS(ctx, m); err != nil {
			t.Fatal(err)
		}
		d, err := LoadDNS(ctx, f.DB, m.ID)
		if err != nil || d == nil {
			t.Fatal(d, err)
		}
		return d
	}
	srv.set(0, recs(a, b))
	d := load()
	want := "[{A 192.0.2.1} {A 192.0.2.2} {NS ns1.example.com} {MX 10 mail.example.com} {TXT v=spf1 ~a}]"
	if got := fmt.Sprint(d.Records); got != want || d.Error != "" || d.Resolver == "" {
		t.Fatalf("%s, error %q, resolver %q", got, d.Error, d.Resolver)
	}
	first := f.now
	f.now += 3600
	srv.set(0, recs(b, a))
	if d = load(); d.Changed != first || d.Checked != f.now {
		t.Error("another order counted as a change")
	}
	f.now += 3600
	srv.set(0, recs(b))
	if d = load(); d.Changed != f.now || len(d.Records) != 4 {
		t.Errorf("change missed: %+v", d)
	}
	changed := f.now
	f.now += 3600
	srv.set(3, nil)
	if d = load(); d.Error != "Name not found" || len(d.Records) != 4 || d.Changed != changed {
		t.Errorf("failure should keep the last answer: %+v", d)
	}
}

type registry struct {
	mu     sync.Mutex
	asked  []string
	down   bool
	bodies map[string]string
}

const record = `{"objectClassName":"domain","ldhName":"EXAMPLE.CO.UK","status":["client transfer prohibited"],
 "events":[{"eventAction":"registration","eventDate":"2001-02-03T04:05:06Z"},{"eventAction":"expiration","eventDate":"2027-06-01T00:00:00Z"},
  {"eventAction":"last changed","eventDate":"bad"}],"nameservers":[{"ldhName":"NS1.EXAMPLE.CO.UK."},{}],
 "entities":[{"roles":["abuse"]},{"roles":["registrar"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Example Registrar <Ltd>"]]]}]}`

func startRDAP(f *fixture) *registry {
	r := &registry{bodies: map[string]string{"example.co.uk": record}}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if q.URL.Path == "/dns.json" {
			fmt.Fprintf(w, `{"services":[[["uk","com"],["http://plain.example/","https://%s/rdap/"]],[["old"],["http://plain.example/"]]]}`, q.Host)
			return
		}
		name := strings.TrimPrefix(q.URL.Path, "/rdap/domain/")
		r.asked = append(r.asked, name)
		b, ok := r.bodies[name]
		switch {
		case r.down:
			w.WriteHeader(500)
		case !ok:
			w.WriteHeader(404)
		default:
			io.WriteString(w, b)
		}
	}))
	f.t.Cleanup(s.Close)
	f.Client, f.BootstrapURL = s.Client(), s.URL+"/dns.json"
	return r
}

func (f *fixture) domain(m monitors.Monitor) *Domain {
	f.t.Helper()
	if err := f.refreshDomains(ctx); err != nil {
		f.t.Fatal(err)
	}
	var name string
	f.DB.R.QueryRow("SELECT coalesce(domain,'') FROM monitors WHERE id=?", m.ID).Scan(&name)
	d, err := LoadDomain(ctx, f.DB, name)
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

func TestRDAP(t *testing.T) {
	f := setup(t)
	r := startRDAP(f)
	m := f.add("https://a.b.example.co.uk/")
	f.add("https://www.example.co.uk/") // shares the domain
	d := f.domain(m)
	if d == nil || d.Name != "example.co.uk" || d.Registrar != "Example Registrar <Ltd>" || d.Created != 981173106 || d.Expires != 1811808000 || d.Updated != 0 ||
		fmt.Sprint(d.Statuses, d.Nameservers) != "[client transfer prohibited] [ns1.example.co.uk]" {
		t.Fatalf("%+v", d)
	}
	if got := strings.Join(r.asked, " "); got != "a.b.example.co.uk b.example.co.uk example.co.uk" {
		t.Errorf("asked for %s", got)
	}
	r.asked = nil
	f.domain(f.add("https://" + strings.Repeat("x.", 60) + "example.net/"))
	if len(r.asked) > 5 {
		t.Errorf("%d questions about one name", len(r.asked))
	}
	r.asked = []string{"", "", ""}
	f.now += 86000
	f.domain(m)
	if len(r.asked) != 3 {
		t.Errorf("asked again within 24 hours: %v", r.asked)
	}

	// Errors keep the details and are retried after 1, 2, 4 ... 24 hours.
	r.down = true
	f.now += 400
	for _, h := range []int64{1, 2, 4, 8, 16, 24, 24} {
		if d = f.domain(m); d.Error == "" || d.Registrar == "" {
			t.Fatalf("%+v", d)
		}
		var next int64
		f.DB.R.QueryRow("SELECT next_at FROM domains").Scan(&next)
		if next != f.now+h*3600 {
			t.Errorf("next attempt in %d h, want %d", (next-f.now)/3600, h)
		}
		f.now = next
	}
	r.down = false
	if d = f.domain(m); d.Error != "" || d.Checked != f.now {
		t.Errorf("not recovered: %+v", d)
	}
}

func TestRDAPUnsupported(t *testing.T) {
	f := setup(t)
	r := startRDAP(f)
	for _, u := range []string{"https://shop.example.de/", "https://shop.example.old/"} {
		if d := f.domain(f.add(u)); d == nil || d.Error != noRDAP {
			t.Errorf("%s: %+v", u, d)
		}
	}
	if len(r.asked) != 0 {
		t.Errorf("asked %v", r.asked)
	}
	for _, u := range []string{"https://192.0.2.1/", "http://intranet/"} {
		if d := f.domain(f.add(u)); d != nil {
			t.Errorf("%s: %+v", u, d)
		}
	}
	if d := f.domain(f.add("https://nobody.com/")); d == nil || d.Error != "Registry does not know this domain" {
		t.Errorf("unregistered: %+v", d)
	}
}

func TestRDAPUntrusted(t *testing.T) {
	f := setup(t)
	r := startRDAP(f)
	r.bodies["big.com"] = `{"objectClassName":"domain","x":"` + strings.Repeat("a", maxReply) + `"}`
	if d := f.domain(f.add("https://big.com/")); d.Error != "Registry sent an incomplete or oversized answer" {
		t.Errorf("oversized: %+v", d)
	}

	c := SafeClient()
	hits := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer s.Close()
	tr := c.Transport.(*http.Transport)
	tr.TLSClientConfig = s.Client().Transport.(*http.Transport).TLSClientConfig
	if _, err := c.Get(s.URL); err == nil || hits > 0 {
		t.Error("connected to a private address")
	}
	for _, to := range []string{"http://example.com/", "https://10.0.0.1/", "https://[::1]/"} {
		req, _ := http.NewRequest("GET", to, nil)
		if c.CheckRedirect(req, nil) == nil {
			t.Errorf("redirect to %s allowed", to)
		}
	}
	if err := f.get(ctx, "http://example.com/", nil); err == nil {
		t.Error("plain HTTP accepted")
	}
}
