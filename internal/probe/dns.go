package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"
)

func publicName(host string) bool {
	if !strings.Contains(host, ".") {
		return false
	}
	for _, suffix := range []string{"localhost", "local", "internal", "home.arpa", "lan", "corp"} {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return false
		}
	}
	return true
}

// Resolve both families against the same server. Do not mix public answers
// with addresses from a split-horizon zone.
func (p *Prober) lookup(ctx context.Context, host string, result *Result) []netip.Addr {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	skip := strings.Contains("\n"+result.SkipAAAA, "\n"+key+"\n")
	if p.PublicDNS && publicName(key) {
		budget := 400 * time.Millisecond
		if end, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(end)/5)
		}
		for i, server := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
			if time.Now().Unix() < p.retryDNS[i].Load() {
				continue
			}
			attempt, cancel := context.WithTimeout(ctx, budget)
			addrs := p.query(attempt, key+".", server, skip, result)
			// A negative answer is specific to this host. Only back off a
			// server when its entire attempt timed out without an address.
			if len(addrs) == 0 && attempt.Err() == context.DeadlineExceeded && ctx.Err() == nil {
				p.retryDNS[i].Store(time.Now().Add(5 * time.Minute).Unix())
			}
			cancel()
			if len(addrs) != 0 || ctx.Err() != nil {
				return addrs
			}
		}
	}
	return p.query(ctx, host, "", skip, result)
}

func (p *Prober) query(ctx context.Context, host, server string, skip bool, result *Result) []netip.Addr {
	dial := p.dnsDial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	// LookupNetIP can return on cancellation while the resolver is still
	// blocked reading a socket. End those reads when this attempt finishes.
	wire, closeSockets := context.WithCancel(ctx)
	defer closeSockets()
	r := &net.Resolver{PreferGo: true, Dial: func(c context.Context, network, addr string) (net.Conn, error) {
		if server != "" {
			addr = server
		}
		conn, err := dial(c, network, addr)
		if err == nil {
			context.AfterFunc(wire, func() { conn.Close() })
		}
		return conn, err
	}}
	if skip {
		v4, _ := r.LookupNetIP(ctx, "ip4", host)
		return v4
	}

	type answer struct {
		ips []netip.Addr
		err error
	}
	v6ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ch := make(chan answer, 1)
	go func() {
		ips, err := r.LookupNetIP(v6ctx, "ip6", host)
		ch <- answer{ips, err}
	}()
	v4, _ := r.LookupNetIP(ctx, "ip4", host)
	if len(v4) == 0 {
		return (<-ch).ips // IPv6-only sites get the full lookup budget.
	}

	// Once IPv4 works, give AAAA a short grace period. A timeout or
	// negative answer suppresses further AAAA requests until the next save.
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	select {
	case a := <-ch:
		if len(a.ips) > 0 {
			return append(v4, a.ips...)
		}
		var de *net.DNSError
		if !errors.Is(a.err, context.DeadlineExceeded) && !(errors.As(a.err, &de) && (de.IsNotFound || de.Timeout())) {
			return v4 // transient server error
		}
	case <-timer.C:
	case <-ctx.Done():
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return v4
		}
	}
	// Bound state even when a redirect generates a new name on every check.
	if len(result.SkipAAAA) < 16384 {
		result.SkipAAAA += strings.ToLower(strings.TrimSuffix(host, ".")) + "\n"
	}
	return v4
}
