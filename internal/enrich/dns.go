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
	wake chan struct{}
}

func (e *Enricher) now() int64 {
	if e.Now != nil {
		return e.Now().Unix()
	}
	return time.Now().Unix()
}

func (e *Enricher) init() { e.once.Do(func() { e.wake = make(chan struct{}, 2) }) }

// Wake looks for monitors without details now.
func (e *Enricher) Wake() {
	e.init()
	for range 2 { // one for each loop
		select {
		case e.wake <- struct{}{}:
		default:
		}
	}
}

// Run refreshes details until ctx ends.
func (e *Enricher) Run(ctx context.Context) error {
	e.init()
	var wg sync.WaitGroup
	for name, refresh := range map[string]func(context.Context) error{"DNS": e.refreshDNS, "domain": e.refreshDomains} {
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
				case <-e.wake:
				case <-time.After(time.Minute):
				}
			}
		}()
	}
	wg.Wait()
	return nil
}

// due lists active monitors matched by a query on m, d and the current time.
func (e *Enricher) due(ctx context.Context, join string) (out []monitors.Monitor, err error) {
	rows, err := e.DB.R.QueryContext(ctx, "SELECT m.id,m.url,coalesce(m.domain,'') FROM monitors m "+join+" AND m.deleted IS NULL AND m.paused IS NULL ORDER BY m.id", e.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m monitors.Monitor
		if err := rows.Scan(&m.ID, &m.URL, &m.Domain); err != nil {
			return nil, err
		}
		if !m.IsIP() && strings.Contains(m.Host(), ".") {
			out = append(out, m)
		}
	}
	return out, rows.Err()
}

func (e *Enricher) refreshDNS(ctx context.Context) error {
	list, err := e.due(ctx, "LEFT JOIN dns d ON d.monitor_id=m.id WHERE (d.checked IS NULL OR d.checked<=?-3600)")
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
			if err := e.DNS(ctx, m); err != nil && ctx.Err() == nil {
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
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
		mu.Lock()
		server = addr
		mu.Unlock()
		return dial(ctx, network, addr)
	}}

	name := m.Host() + "." // absolute, so no search domains are tried
	found := map[string][]string{}
	failed := map[string]error{}
	note := func(t string, err error, add func()) {
		var de *net.DNSError
		if err == nil {
			add()
		} else if !errors.As(err, &de) || !de.IsNotFound {
			failed[t] = err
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

	host, _, _ := net.SplitHostPort(server)
	now := e.now()
	return e.DB.Tx(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
		var url, old string
		if err := tx.QueryRow("SELECT url FROM monitors WHERE id=? AND deleted IS NULL", m.ID).Scan(&url); err == sql.ErrNoRows || err == nil && url != m.URL {
			return nil // changed meanwhile
		} else if err != nil {
			return err
		}
		err := tx.QueryRow("SELECT answer FROM dns WHERE monitor_id=?", m.ID).Scan(&old)
		isNew := err == sql.ErrNoRows
		if err != nil && !isNew {
			return err
		}
		answer := old
		if msg == "" {
			var lines []string
			for _, t := range recordTypes {
				if failed[t] != nil { // keep what we knew about this type
					for _, l := range strings.Split(old, "\n") {
						if strings.HasPrefix(l, t+" ") {
							lines = append(lines, l)
						}
					}
					continue
				}
				slices.Sort(found[t])
				for i, v := range found[t] {
					if i == 30 {
						break
					}
					lines = append(lines, t+" "+v)
				}
			}
			answer = strings.Join(lines, "\n")
		}
		_, err = tx.Exec(`INSERT INTO dns VALUES(?1,?2,?2,?3,?4,?5,?6) ON CONFLICT DO UPDATE SET checked=?2,ms=?3,resolver=?4,error=?6,answer=?5,
			changed=CASE WHEN answer=?5 THEN changed ELSE ?2 END`, m.ID, now, took, host, answer, msg)
		return err
	})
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
	Checked, Changed int64
	Ms               int
	Resolver, Error  string
	Records          []Record
}

// LoadDNS returns nil when the name has not been looked up yet.
func LoadDNS(ctx context.Context, db *store.DB, monitor int64) (*DNSInfo, error) {
	var d DNSInfo
	var answer string
	err := db.R.QueryRowContext(ctx, "SELECT checked,changed,ms,resolver,answer,error FROM dns WHERE monitor_id=?", monitor).
		Scan(&d.Checked, &d.Changed, &d.Ms, &d.Resolver, &answer, &d.Error)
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
