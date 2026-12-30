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
	logger := debugLog(ctx)
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	skip := strings.Contains("\n"+result.SkipAAAA, "\n"+key+"\n")
	if logger != nil {
		logger.Debug("dns.start", "public", p.PublicDNS && publicName(key), "skip_aaaa", skip)
	}
	if p.PublicDNS && publicName(key) {
		budget := 400 * time.Millisecond
		if end, ok := ctx.Deadline(); ok {
			budget = min(budget, time.Until(end)/5)
		}
		attempt, cancel := context.WithTimeout(ctx, budget)
		type answer struct {
			server   string
			ips      []netip.Addr
			skipAAAA string
		}
		answers := make(chan answer, 2)
		pending := 0
		previous := result.SkipAAAA
		for i, server := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
			if time.Now().Unix() < p.retryDNS[i].Load() {
				if logger != nil {
					logger.Debug("dns.cooldown", "resolver", server)
				}
				continue
			}
			pending++
			go func() {
				// Only the winning answer can change this monitor's AAAA state.
				local := Result{SkipAAAA: previous}
				addrs := p.query(attempt, key+".", server, skip, &local)
				if len(addrs) == 0 && attempt.Err() == context.DeadlineExceeded && ctx.Err() == nil {
					p.retryDNS[i].Store(time.Now().Add(5 * time.Minute).Unix())
				}
				answers <- answer{server, addrs, local.SkipAAAA}
			}()
		}
		for range pending {
			a := <-answers
			if len(a.ips) > 0 {
				cancel()
				result.SkipAAAA = a.skipAAAA
				result.resolver = a.server
				if logger != nil {
					logger.Debug("dns.selected", "resolver", a.server, "suppress_aaaa", previous != result.SkipAAAA)
				}
				return a.ips
			}
		}
		cancel()
		if ctx.Err() != nil {
			return nil
		}
	}
	previous := result.SkipAAAA
	result.resolver = "system"
	ips := p.query(ctx, host, "", skip, result)
	if logger != nil {
		logger.Debug("dns.system", "fallback", p.PublicDNS && publicName(key), "suppress_aaaa", previous != result.SkipAAAA)
	}
	return ips
}

func (p *Prober) query(ctx context.Context, host, server string, skip bool, result *Result) []netip.Addr {
	logger := debugLog(ctx)
	if logger != nil {
		name := server
		if name == "" {
			name = "system"
		}
		logger = logger.With("resolver", name)
	}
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
		if logger != nil {
			logger.Debug("dns.dial", "network", network, "address", addr, "result", outcome(err))
		}
		if err == nil {
			context.AfterFunc(wire, func() { conn.Close() })
		}
		return conn, err
	}}
	lookup := func(c context.Context, family string) ([]netip.Addr, error) {
		if logger == nil {
			return r.LookupNetIP(c, family, host)
		}
		start := time.Now()
		ips, err := r.LookupNetIP(c, family, host)
		qtype := "A"
		if family == "ip6" {
			qtype = "AAAA"
		}
		logger.Debug("dns.answer", "type", qtype, "lookup_us", time.Since(start).Microseconds(), "result", outcome(err), "addresses", ips)
		return ips, err
	}
	if skip {
		v4, _ := lookup(ctx, "ip4")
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
		ips, err := lookup(v6ctx, "ip6")
		ch <- answer{ips, err}
	}()
	v4, _ := lookup(ctx, "ip4")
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
	suppressAAAA(result, strings.ToLower(host))
	return v4
}
