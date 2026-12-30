package probe

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"monitor/internal/check"
	"monitor/internal/monitors"
)

// Each prober has one resolver policy. Keep split DNS answers and monitor
// activity private to the workspace. Preserve absolute vs search-list names.
type dnsKey struct {
	workspace int64
	host      string
	v4        bool
}

type LookupInfo struct {
	At              time.Time
	Duration        time.Duration
	Resolver        string
	Refresh, Failed bool
}

type dnsEntry struct {
	info                 LookupInfo
	ips                  []netip.Addr
	until, refresh, used time.Time
	only4                bool
	busy                 *dnsFlight
	users                map[int64]bool
}

type dnsFlight struct {
	done chan struct{}
	err  error
}

func (e *dnsEntry) start() {
	e.busy = &dnsFlight{done: make(chan struct{})}
}

type DNSCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	entries map[dnsKey]*dnsEntry
}

func NewDNSCache(ttl time.Duration) *DNSCache {
	return &DNSCache{ttl: ttl, now: time.Now, entries: make(map[dnsKey]*dnsEntry)}
}

// Invalidate also forgets redirect targets used by this monitor. In-flight
// lookups finish on detached entries and cannot repopulate the cache.
func (c *DNSCache) Invalidate(m monitors.Monitor) {
	host := m.Host()
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if k.workspace == m.Workspace && (e.users[m.ID] || strings.TrimSuffix(k.host, ".") == host) {
			delete(c.entries, k)
		}
	}
}

// Stop scheduling refreshes when the last monitor using a name is removed.
func (c *DNSCache) Forget(workspace, id int64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range c.entries {
		if k.workspace == workspace && e.users[id] {
			delete(e.users, id)
			if len(e.users) == 0 {
				delete(c.entries, k)
			}
		}
	}
}

// A late TCP failure must not evict a newer answer or a concurrent refresh.
type dnsUse struct {
	key   dnsKey
	entry *dnsEntry
	until time.Time
	hit   bool
}

func (c *DNSCache) drop(use dnsUse) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[use.key]; e == use.entry && e.until.Equal(use.until) {
		e.ips = nil
		e.refresh = time.Time{}
	}
}

// Latest reports wire lookups only, including failed refresh attempts.
func (c *DNSCache) Latest(m *monitors.Monitor) (info LookupInfo) {
	if c == nil {
		return
	}
	host := m.Host()
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, host := range []string{host, host + "."} {
		for _, v4 := range []bool{false, true} {
			e := c.entries[dnsKey{m.Workspace, host, v4}]
			if e != nil && e.users[m.ID] && e.info.At.After(info.At) {
				info = e.info
			}
		}
	}
	return
}

func (p *Prober) addresses(ctx context.Context, key dnsKey, id int64, res *Result) ([]netip.Addr, dnsUse, error) {
	c := p.Cache
	if c == nil {
		ips, err := p.liveLookup(ctx, key.host, res)
		return ips, dnsUse{}, err
	}
	logger := debugLog(ctx)
	for {
		if ctx.Err() != nil {
			return nil, dnsUse{}, ctx.Err()
		}
		k := key
		c.mu.Lock()
		now := c.now()
		e := c.entries[k]
		// A dual lookup that learned there is no AAAA can be reused
		// after the monitor persists that decision.
		if k.v4 && e == nil {
			dual := dnsKey{k.workspace, k.host, false}
			if prev := c.entries[dual]; prev != nil && prev.only4 {
				e = prev
				k = dual
			}
		}
		if e == nil {
			// A changing redirect hostname must not grow the map forever.
			if len(c.entries) >= 2048 {
				var oldest dnsKey
				var at time.Time
				for key, v := range c.entries {
					if at.IsZero() || v.used.Before(at) {
						oldest, at = key, v.used
					}
				}
				delete(c.entries, oldest)
			}
			e = &dnsEntry{users: make(map[int64]bool), only4: k.v4}
			c.entries[k] = e
		}
		e.users[id] = true
		e.used = now
		if now.Before(e.until) && len(e.ips) > 0 {
			ips := e.ips
			use := dnsUse{k, e, e.until, true}
			age := c.ttl - e.until.Sub(now)
			if e.only4 {
				suppressAAAA(res, k.host)
			}
			c.mu.Unlock()
			if logger != nil {
				logger.Debug("dns.cache", "hit", true, "age_ms", age.Milliseconds())
			}
			allowed, err := p.allowed(ips)
			return allowed, use, err
		}
		if flight := e.busy; flight != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return nil, dnsUse{}, ctx.Err()
			case <-flight.done:
				if flight.err != nil {
					return nil, dnsUse{}, flight.err
				}
				continue
			}
		}
		// In uncached mode, independent checks must not queue behind
		// each other. Only the latest timing is shared.
		if c.ttl > 0 {
			e.start()
		}
		only4 := e.only4
		c.mu.Unlock()
		if logger != nil {
			logger.Debug("dns.cache", "hit", false, "ttl_ms", c.ttl.Milliseconds())
		}
		if only4 {
			suppressAAAA(res, k.host)
		}
		return p.populate(ctx, k, e, res, false)
	}
}

func suppressAAAA(res *Result, host string) {
	key := strings.TrimSuffix(host, ".") + "\n"
	if len(res.SkipAAAA) < 16384 && !strings.Contains("\n"+res.SkipAAAA, "\n"+key) {
		res.SkipAAAA += key
	}
}

func (p *Prober) liveLookup(ctx context.Context, host string, res *Result) ([]netip.Addr, error) {
	res.resolver = ""
	var ips []netip.Addr
	var err error
	if p.Lookup != nil {
		ips, err = p.Lookup(ctx, host)
	} else {
		ips = p.lookup(ctx, host, res)
	}
	if err != nil || len(ips) == 0 {
		return nil, failure(check.CodeDNS)
	}
	return p.allowed(ips)
}

func (p *Prober) populate(ctx context.Context, k dnsKey, e *dnsEntry, res *Result, refresh bool) ([]netip.Addr, dnsUse, error) {
	c := p.Cache
	start := time.Now()
	ips, err := p.liveLookup(ctx, k.host, res)
	elapsed := time.Since(start)
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	e.info = LookupInfo{At: now, Duration: elapsed, Resolver: res.resolver, Refresh: refresh, Failed: err != nil}
	if c.ttl == 0 {
		return ips, dnsUse{}, err
	}
	// A caller with a shorter deadline cannot fail other waiting checks.
	if ctx.Err() == nil && !refresh {
		e.busy.err = err
	}
	close(e.busy.done)
	e.busy = nil
	if err == nil {
		e.ips = slices.Clone(ips)
		e.until = now.Add(c.ttl)
		e.only4 = strings.Contains("\n"+res.SkipAAAA, "\n"+strings.TrimSuffix(k.host, ".")+"\n")
		e.refresh = now.Add(c.ttl - c.ttl/5)
	} else if errors.Is(err, failure(check.CodeBlocked)) {
		e.ips = nil
	}
	return ips, dnsUse{k, e, e.until, false}, err
}

// RefreshDNS keeps frequently used answers warm. Stop refreshing idle
// targets after one TTL, even if a monitor was paused or deleted.
func (p *Prober) RefreshDNS(ctx context.Context) error {
	c := p.Cache
	if c == nil || c.ttl == 0 {
		<-ctx.Done()
		return nil
	}
	ticker := time.NewTicker(min(time.Second, c.ttl/20))
	defer ticker.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, 8)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		c.mu.Lock()
		now := c.now()
		for k, e := range c.entries {
			if e.busy != nil || e.refresh.IsZero() || now.Before(e.refresh) || !now.Before(e.until) || now.Sub(e.used) >= c.ttl {
				continue
			}
			if len(slots) == cap(slots) {
				break
			}
			slots <- struct{}{}
			e.start()
			e.refresh = time.Time{}
			res := &Result{}
			if e.only4 {
				suppressAAAA(res, k.host)
			}
			wg.Go(func() {
				defer func() { <-slots }()
				work, cancel := context.WithTimeout(ctx, min(10*time.Second, c.ttl/5))
				defer cancel()
				if p.Debug != nil {
					work = context.WithValue(work, debugKey{}, p.Debug.With("workspace", k.workspace, "host", k.host, "refresh", true))
				}
				start := time.Now()
				_, _, err := p.populate(work, k, e, res, true)
				if logger := debugLog(work); logger != nil {
					logger.Debug("dns.refresh", "lookup_us", time.Since(start).Microseconds(), "result", outcome(err))
				}
			})
		}
		c.mu.Unlock()
	}
}
