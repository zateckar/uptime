package probe

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"monitor/internal/check"
)

func TestCacheAAAAAndLogging(t *testing.T) {
	addr, count := testResolver(t, []byte{127, 0, 0, 1}, nil)
	p := local(nil)
	p.Lookup = nil
	p.Cache = NewDNSCache(5 * time.Minute)
	var logs bytes.Buffer
	p.Debug = slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p.dnsDial = func(c context.Context, n, s string) (net.Conn, error) { return (&net.Dialer{}).DialContext(c, n, addr) }
	s := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	m := mon("http://site.example.:" + port(s))
	first := p.Do(ctx, m)
	want(t, "fresh", first, 204)
	m.SkipAAAA = first.SkipAAAA
	if m.SkipAAAA == "" {
		t.Fatal("missing AAAA decision")
	}
	want(t, "hit", p.Do(ctx, m), 204)
	if count.Load() != 1 || !strings.Contains(logs.String(), `"hit":true`) || !strings.Contains(logs.String(), `"age_ms":`) {
		t.Fatal(logs.String())
	}
	if info := p.Cache.Latest(&m); info.Resolver != "system" || info.Failed {
		t.Fatal(info)
	}
	p.Cache.Invalidate(m)
	m.SkipAAAA = ""
	want(t, "saved", p.Do(ctx, m), 204)
	if count.Load() != 2 {
		t.Fatal("save must recheck AAAA")
	}
}

func TestCacheSharedAndBoundedByTTL(t *testing.T) {
	p := local(nil)
	p.Cache = NewDNSCache(5 * time.Minute)
	now := time.Now()
	p.Cache.now = func() time.Time { return now }
	var calls int
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		calls++
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	s := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	m := mon("http://site.example:" + port(s))
	m.ID, m.Workspace = 1, 1
	want(t, "cold", p.Do(ctx, m), 200)
	info := p.Cache.Latest(&m)
	if info.At.IsZero() || info.Refresh || info.Failed {
		t.Fatal(info)
	}
	now = now.Add(4 * time.Minute)
	m.ID++
	want(t, "shared", p.Do(ctx, m), 200)
	if calls != 1 || p.Cache.Latest(&m) != info {
		t.Fatal("cache hit replaced lookup timing")
	}
	p.Policy = Policy{}
	want(t, "revalidate", p.Do(ctx, m), check.Failed|check.CodeBlocked)
	p.Policy = local(nil).Policy
	now = now.Add(time.Minute)
	want(t, "expired", p.Do(ctx, m), 200)
	if calls != 2 {
		t.Fatal(calls)
	}
	m.Workspace++
	want(t, "isolated", p.Do(ctx, m), 200)
	p.Cache.Invalidate(m)
	want(t, "saved", p.Do(ctx, m), 200)
	if calls != 4 {
		t.Fatal(calls)
	}
	p.Cache = NewDNSCache(0)
	want(t, "off", p.Do(ctx, m), 200)
	want(t, "off", p.Do(ctx, m), 200)
	if calls != 6 || p.Cache.Latest(&m).At.IsZero() {
		t.Fatal("disabled cache must still report live timing")
	}
}

func TestCacheRefresh(t *testing.T) {
	for _, mode := range []string{"success", "failure", "save"} {
		t.Run(mode, func(t *testing.T) {
			p := local(nil)
			p.Cache = NewDNSCache(time.Second)
			var ms atomic.Int64
			base := time.Now()
			p.Cache.now = func() time.Time { return base.Add(time.Duration(ms.Load()) * time.Millisecond) }
			started, release := make(chan struct{}), make(chan struct{})
			var calls atomic.Int32
			p.Lookup = func(c context.Context, _ string) ([]netip.Addr, error) {
				i := calls.Add(1)
				if i == 2 {
					close(started)
					select {
					case <-release:
					case <-c.Done():
						return nil, c.Err()
					}
				}
				if i > 1 && mode == "failure" {
					return nil, errors.New("resolver unavailable")
				}
				return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, byte(i)})}, nil
			}
			m := mon("http://site.example")
			lookup := func(wantIP string) {
				t.Helper()
				ips, _, err := p.addresses(ctx, dnsKey{0, m.Host(), false}, m.ID, &Result{})
				if wantIP == "" {
					if err == nil || len(ips) > 0 {
						t.Fatal("stale answer", ips)
					}
				} else if err != nil || len(ips) != 1 || ips[0].String() != wantIP {
					t.Fatal(ips, err)
				}
			}
			lookup("127.0.0.1")
			c, cancel := context.WithTimeout(ctx, 3*time.Second)
			done := make(chan struct{})
			go func() { p.RefreshDNS(c); close(done) }()
			defer func() { cancel(); <-done }()
			ms.Store(810)
			select {
			case <-started:
			case <-c.Done():
				t.Fatal("no proactive lookup")
			}
			lookup("127.0.0.1")
			if mode == "save" {
				p.Cache.Invalidate(m)
				lookup("127.0.0.3")
			}
			close(release)
			if mode == "save" {
				cancel()
				<-done
				lookup("127.0.0.3")
				return
			}
			for !p.Cache.Latest(&m).Refresh {
				if c.Err() != nil {
					t.Fatal("refresh did not finish")
				}
				time.Sleep(time.Millisecond)
			}
			if p.Cache.Latest(&m).Failed != (mode == "failure") {
				t.Fatal("wrong refresh status")
			}
			ms.Store(1000)
			if mode == "failure" {
				lookup("")
			} else {
				lookup("127.0.0.2")
			}
		})
	}
}

func TestCacheConcurrentMiss(t *testing.T) {
	p := local(nil)
	p.Cache = NewDNSCache(time.Minute)
	var calls atomic.Int32
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		calls.Add(1)
		time.Sleep(10 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("1.2.3.4")}, nil
	}
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			ips, _, err := p.addresses(ctx, dnsKey{1, "site.example", false}, int64(i), &Result{})
			if err != nil || len(ips) != 1 {
				t.Error(ips, err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}

func TestCacheConnectionRetry(t *testing.T) {
	p := local(nil)
	p.Cache = NewDNSCache(time.Minute)
	var lookups, dials int
	var requests atomic.Int32
	s := serve(t, func(w http.ResponseWriter, r *http.Request) { requests.Add(1) })
	m := mon("http://site.example:" + port(s))
	m.Method, m.Body = "POST", "payload"
	p.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		lookups++
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	p.Dial = func(c context.Context, n, a string) (net.Conn, error) {
		dials++
		if dials == 2 || dials >= 4 {
			return nil, errors.New("connection refused")
		}
		return (&net.Dialer{}).DialContext(c, n, a)
	}
	want(t, "cold", p.Do(ctx, m), 200)
	want(t, "retried", p.Do(ctx, m), 200)
	want(t, "retry limit", p.Do(ctx, m), check.Failed|check.CodeConnect)
	if requests.Load() != 2 || dials != 5 || lookups != 3 {
		t.Fatal(requests.Load(), dials, lookups)
	}
}
