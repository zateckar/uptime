package enrich

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"monitor/internal/check"
	"monitor/internal/monitors"
	"monitor/internal/store"
)

// Enricher refreshes DNS and domain details in the background.
type Enricher struct {
	DB           *store.DB
	Client       *http.Client
	BootstrapURL string // IANA list of RDAP servers
	Resolver     *net.Resolver
	Now          func() time.Time

	once sync.Once
	wake [2]chan struct{}
}

func (e *Enricher) now() int64 {
	if e.Now != nil {
		return e.Now().Unix()
	}
	return time.Now().Unix()
}

func (e *Enricher) init() {
	e.once.Do(func() {
		for i := range e.wake {
			e.wake[i] = make(chan struct{}, 1)
		}
	})
}

// Wake looks for monitors without details now.
func (e *Enricher) Wake() {
	e.init()
	for _, wake := range e.wake {
		select {
		case wake <- struct{}{}:
		default:
		}
	}
}

// Run refreshes details until ctx ends.
func (e *Enricher) Run(ctx context.Context) error {
	e.init()
	var wg sync.WaitGroup
	for i, refresh := range []func(context.Context) error{e.refreshDNS, e.refreshDomains} {
		name := []string{"DNS", "domain"}[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if err := refresh(ctx); err != nil && ctx.Err() == nil {
					log.Printf("%s details could not be refreshed: %v", name, err)
				}
				select {
				case <-ctx.Done():
					return
				case <-e.wake[i]:
				case <-time.After(time.Minute):
				}
			}
		}()
	}
	wg.Wait()
	return nil
}

func (e *Enricher) refreshDNS(ctx context.Context) error {
	list, err := e.due(ctx, "dns", "LEFT JOIN dns d ON d.monitor_id=m.id",
		"d.checked IS NULL OR d.checked<=?-CASE WHEN d.error='' THEN 86400 ELSE 300 END")
	if err != nil {
		return err
	}
	var wg sync.WaitGroup
	limit := make(chan struct{}, 4)
	for _, m := range list {
		wg.Add(1)
		limit <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-limit }()
			err := e.DNS(ctx, m.Monitor)
			if err == nil {
				err = e.finish(ctx, m, "dns")
			}
			if err != nil && ctx.Err() == nil {
				log.Printf("DNS details of monitor %d were not saved: %v", m.ID, err)
			}
		}()
	}
	wg.Wait()
	return nil
}

// recordTypes in the order they are shown.
var recordTypes = []string{"A", "AAAA", "CNAME", "NS", "MX", "TXT"}

// DNS looks up a monitor's name and stores the current answer.
func (e *Enricher) DNS(ctx context.Context, m monitors.Monitor) error {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	var mu sync.Mutex
	var server string
	base := e.Resolver
	if base == nil {
		base = &net.Resolver{}
	}
	dial := base.Dial
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	r := &net.Resolver{PreferGo: true, StrictErrors: true, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		server = addr
		mu.Unlock()
		return dial(ctx, network, addr)
	}}

	name := m.Host() + "." // absolute, so no search domains are tried
	found := map[string][]string{}
	var failed []string
	note := func(t string, err error, add func()) {
		var de *net.DNSError
		if err == nil {
			add()
		} else if !errors.As(err, &de) || !de.IsNotFound {
			failed = append(failed, t)
		}
	}
	start := time.Now()
	addrs, err := r.LookupNetIP(ctx, "ip", name)
	took := check.Ms(time.Since(start))
	for _, a := range addrs {
		t := "AAAA"
		if a = a.Unmap(); a.Is4() {
			t = "A"
		}
		found[t] = append(found[t], a.String())
	}
	if err == nil {
		c, err := r.LookupCNAME(ctx, name)
		note("CNAME", err, func() {
			if !strings.EqualFold(c, name) {
				found["CNAME"] = []string{strings.TrimSuffix(c, ".")}
			}
		})
		ns, err := r.LookupNS(ctx, name)
		note("NS", err, func() {
			for _, n := range ns {
				found["NS"] = append(found["NS"], strings.TrimSuffix(n.Host, "."))
			}
		})
		mx, err := r.LookupMX(ctx, name)
		note("MX", err, func() {
			for _, x := range mx {
				found["MX"] = append(found["MX"], fmt.Sprintf("%d %s", x.Pref, strings.TrimSuffix(x.Host, ".")))
			}
		})
		txt, err := r.LookupTXT(ctx, name)
		note("TXT", err, func() {
			for _, x := range txt {
				found["TXT"] = append(found["TXT"], line(x))
			}
		})
	}
	msg := ""
	if len(failed) > 0 {
		msg = "Lookup failed for " + strings.Join(failed, ", ")
	}
	if err != nil {
		var de *net.DNSError
		switch {
		case errors.As(err, &de) && de.IsNotFound:
			msg = "Name not found"
		case errors.As(err, &de) && de.IsTimeout:
			msg = "Resolver did not answer"
		default:
			msg = "Resolver returned an error"
		}
	}
	if parent := context.Cause(ctx); parent != nil && !errors.Is(parent, context.DeadlineExceeded) {
		return parent
	}

	mu.Lock()
	host, _, _ := net.SplitHostPort(server)
	mu.Unlock()
	var lines []string
	if msg == "" {
		for _, t := range recordTypes {
			slices.Sort(found[t])
			for _, v := range found[t][:min(len(found[t]), 30)] {
				lines = append(lines, t+" "+v)
			}
		}
	}
	// Save one complete snapshot. A failed attempt updates only its own
	// timing and error, even if some of the record lookups succeeded.
	_, err = e.DB.W.ExecContext(context.WithoutCancel(ctx), `INSERT INTO dns(monitor_id,checked,changed,ms,resolver,answer,error,succeeded)
		SELECT id,?2,?2,?3,?4,?5,?6,CASE WHEN ?6='' THEN ?2 END FROM monitors
		WHERE id=?1 AND url=?7 AND deleted IS NULL AND paused IS NULL
		ON CONFLICT(monitor_id) DO UPDATE SET checked=?2,ms=?3,resolver=?4,error=?6,
		answer=CASE WHEN ?6='' THEN ?5 ELSE answer END,
		succeeded=coalesce(excluded.succeeded,succeeded),
		changed=CASE WHEN ?6='' AND answer<>?5 THEN ?2 ELSE changed END`,
		m.ID, e.now(), took, host, strings.Join(lines, "\n"), msg, m.URL)
	return err
}

// line makes untrusted text safe to store as one line.
func line(s string) string {
	s = strings.Join(strings.Fields(strings.ToValidUTF8(s, "?")), " ")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}

// Record is one DNS record.
type Record struct{ Type, Value string }

type DNSInfo struct {
	Checked, Changed, Succeeded int64
	Ms                          int
	Resolver, Error             string
	Records                     []Record
}

// LoadDNS returns nil when the name has not been looked up yet.
func LoadDNS(ctx context.Context, db *store.DB, monitor int64) (*DNSInfo, error) {
	var d DNSInfo
	var answer string
	err := db.R.QueryRowContext(ctx, "SELECT checked,changed,ms,resolver,answer,error,coalesce(succeeded,0) FROM dns WHERE monitor_id=?", monitor).
		Scan(&d.Checked, &d.Changed, &d.Ms, &d.Resolver, &answer, &d.Error, &d.Succeeded)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	for _, l := range strings.Split(answer, "\n") {
		if t, v, ok := strings.Cut(l, " "); ok {
			d.Records = append(d.Records, Record{t, v})
		}
	}
	return &d, err
}
