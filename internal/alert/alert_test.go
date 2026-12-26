package alert

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"monitor/internal/check"
	"monitor/internal/engine"
	"monitor/internal/secret"
	"monitor/internal/store"
)

var ctx = context.Background()

const (
	t0    = 1_798_294_800 // 26 Dec 2026 14:20 UTC
	hook  = "https://hooks.slack.com/services/T0/B0/sl4cksecret"
	token = "123456:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAtg53cret"
)

type sent struct{ url, body string }

type fake struct {
	mu    sync.Mutex
	log   []sent
	reply func(n int, r *http.Request) (int, http.Header, string, error)
}

func (f *fake) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.log = append(f.log, sent{r.URL.String(), string(b)})
	n := len(f.log)
	f.mu.Unlock()
	code, h, body := 200, http.Header{}, `{"ok":true}`
	if f.reply != nil {
		var err error
		if code, h, body, err = f.reply(n, r); err != nil {
			return nil, err
		}
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func (f *fake) sent() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.log...)
}

type fixture struct {
	*Outbox
	*fake
	t    *testing.T
	path string
	now  int64
}

func (f *fixture) attach() {
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	db, err := store.Open(f.path, box)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { db.Close() })
	f.Outbox = &Outbox{Channels: &Channels{db, box}, BaseURL: "https://m.example", Client: &http.Client{Transport: f.fake},
		Now: func() time.Time { return time.Unix(f.now, 0) }}
}

func setup(t *testing.T) *fixture {
	f := &fixture{t: t, path: filepath.Join(t.TempDir(), "x.db"), now: t0 + 180, fake: &fake{}}
	f.attach()
	f.exec("INSERT INTO workspaces VALUES(1,'A',0)")
	f.exec("INSERT INTO monitors(id,workspace_id,name,url,method,every,timeout,expect,redirects,threshold,cert_days,created) VALUES(1,1,'Checkout <!channel> & API','https://x/','GET',60,10,'200',5,3,14,0)")
	for _, c := range []*Channel{{Workspace: 1, Kind: Slack, Name: "Ops", Config: Config{URL: hook}}, {Workspace: 1, Kind: Telegram, Name: "Call", Config: Config{Token: token, Chat: "-100"}}} {
		if e := c.Validate(); len(e) > 0 {
			t.Fatal(e)
		}
		if err := f.Save(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	f.exec("INSERT INTO outages(id,monitor_id,started,opened,fails,code) VALUES(1,1,?,?,3,?)", t0, t0+120, check.Failed|503)
	return f
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.DB.W.Exec(q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) add(channel, kind int) {
	f.exec("INSERT INTO alerts(monitor_id,channel_id,outage_id,kind,created,next_at) VALUES(1,?,1,?,?,?)", channel, kind, f.now, f.now)
}

// drain dispatches until nothing is due.
func (f *fixture) drain() {
	f.t.Helper()
	f.init()
	for {
		n := len(f.sent())
		var wg sync.WaitGroup
		if _, err := f.dispatch(ctx, &wg); err != nil {
			f.t.Fatal(err)
		}
		wg.Wait()
		if len(f.sent()) == n {
			return
		}
	}
}

func (f *fixture) state(id int) (attempts int, next, done int64, msg string) {
	f.t.Helper()
	if err := f.DB.R.QueryRow("SELECT attempts,coalesce(next_at,0),coalesce(done,0),coalesce(error,'') FROM alerts WHERE id=?", id).Scan(&attempts, &next, &done, &msg); err != nil {
		f.t.Fatal(err)
	}
	return
}

func TestBackoff(t *testing.T) {
	for i, want := range []time.Duration{30, 60, 120, 240, 480, 960, 1920, 3600, 3600} {
		if got := backoff(i + 1); got != want*time.Second {
			t.Errorf("attempt %d: %v", i+1, got)
		}
	}
	if backoff(200) != time.Hour {
		t.Error("overflow")
	}
}

func TestRetryUntilGivingUp(t *testing.T) {
	f := setup(t)
	f.reply = func(int, *http.Request) (int, http.Header, string, error) { return 503, nil, "busy", nil }
	f.add(1, engine.AlertDown)
	created := f.now
	f.drain()
	if n, next, _, _ := f.state(1); n != 1 || next != created+30 {
		t.Fatalf("attempts %d, next in %d s", n, next-created)
	}
	last := 0
	for i := 0; i < 100; i++ {
		n, next, done, msg := f.state(1)
		if next == 0 {
			if done == 0 || !strings.HasPrefix(msg, "Gave up after 24 hours.") || f.now-created > 86400 || f.now-created < 80000 {
				t.Fatalf("ended after %d s: %q", f.now-created, msg)
			}
			last = n
			break
		}
		f.now = next
		f.drain()
	}
	if last < 20 {
		t.Errorf("gave up after %d attempts", last)
	}
}

func TestRetryAfter(t *testing.T) {
	f := setup(t)
	f.reply = func(_ int, r *http.Request) (int, http.Header, string, error) {
		if r.URL.Host == "hooks.slack.com" {
			return 429, http.Header{"Retry-After": {"90"}}, "slow down", nil
		}
		return 429, nil, `{"ok":false,"description":"Too Many Requests","parameters":{"retry_after":77}}`, nil
	}
	f.add(1, engine.AlertDown)
	f.add(2, engine.AlertDown)
	f.add(1, engine.AlertCert) // held back by the channel's request to wait
	f.drain()
	_, slack, _, _ := f.state(1)
	_, tg, _, _ := f.state(2)
	n, _, _, _ := f.state(3)
	if slack != f.now+90 || tg != f.now+77 || n != 0 {
		t.Errorf("Slack in %d s, Telegram in %d s, third alert tried %d times", slack-f.now, tg-f.now, n)
	}
}

func TestPermanent(t *testing.T) {
	for code, permanent := range map[int]bool{302: true, 400: true, 401: true, 403: true, 404: true, 410: true, 408: false, 429: false, 500: false, 502: false} {
		f := setup(t)
		f.reply = func(int, *http.Request) (int, http.Header, string, error) { return code, nil, "no_service", nil }
		f.add(1, engine.AlertDown)
		f.drain()
		if _, next, done, _ := f.state(1); (next == 0) != permanent || (done > 0) != permanent {
			t.Errorf("status %d: next %d", code, next)
		}
		f.DB.Close()
	}
}

func TestSurvivesRestart(t *testing.T) {
	f := setup(t)
	f.reply = func(n int, _ *http.Request) (int, http.Header, string, error) {
		if n == 1 {
			return 0, nil, "", errors.New("connection refused")
		}
		return 200, nil, "ok", nil
	}
	f.add(1, engine.AlertDown)
	f.drain()
	f.DB.Close()
	f.attach()
	f.now += 30
	f.drain()
	if n, next, done, msg := f.state(1); n != 2 || next != 0 || done != f.now || msg != "" {
		t.Errorf("%d attempts, next %d, done %d, %q", n, next, done, msg)
	}
	f.drain()
	if len(f.sent()) != 2 {
		t.Error("sent again after success")
	}
}

func TestOrder(t *testing.T) {
	f := setup(t)
	f.reply = func(_ int, r *http.Request) (int, http.Header, string, error) {
		if r.URL.Host == "hooks.slack.com" {
			return 500, nil, "", nil
		}
		return 200, nil, `{"ok":true}`, nil
	}
	f.exec("UPDATE outages SET ended=?", t0+360)
	for _, kind := range []int{engine.AlertDown, engine.AlertRecovered} {
		f.add(1, kind)
		f.add(2, kind)
	}
	f.drain()
	if n, _, _, _ := f.state(3); n != 0 {
		t.Error("Slack: recovery was sent before the down alert")
	}
	if _, _, done, _ := f.state(4); done == 0 {
		t.Error("Telegram was held up by Slack")
	}
	f.reply = nil
	f.now += 30
	f.drain()
	if _, _, done, _ := f.state(3); done == 0 {
		t.Error("the recovery was never sent")
	}
}

func TestNoSecretsInErrors(t *testing.T) {
	f := setup(t)
	f.reply = func(_ int, r *http.Request) (int, http.Header, string, error) {
		return 500, nil, "failed for " + r.URL.String(), nil
	}
	f.add(1, engine.AlertDown)
	f.add(2, engine.AlertDown)
	f.drain()
	f.reply = func(_ int, r *http.Request) (int, http.Header, string, error) {
		return 0, nil, "", errors.New("dial " + r.URL.String())
	}
	f.now += 60
	f.drain()
	for id := 1; id <= 2; id++ {
		if n, _, _, msg := f.state(id); n != 2 || msg == "" || strings.Contains(msg, "s3cret") || strings.Contains(msg, "53cret") || strings.Contains(msg, "sl4ck") {
			t.Errorf("alert %d after %d attempts: %q", id, n, msg)
		}
	}
	f.exec("PRAGMA wal_checkpoint(TRUNCATE)")
	b, _ := os.ReadFile(f.path)
	if bytes.Contains(b, []byte("53cret")) || bytes.Contains(b, []byte("sl4ck")) {
		t.Error("a secret is stored in plain text")
	}
}

func TestValidate(t *testing.T) {
	for _, u := range []string{"", "http://hooks.slack.com/x", "https://hooks.slack.com", "https://hooks.slack.com.evil.example/x", "https://evil@hooks.slack.com/x", "https://hooks.slack.com:8443/x"} {
		c := Channel{Kind: Slack, Name: "x", Config: Config{URL: u}}
		if c.Validate()["url"] == "" {
			t.Errorf("accepted %q", u)
		}
	}
	c := Channel{Kind: Telegram, Name: "x", Config: Config{Token: "1:../../x", Chat: "a b"}}
	if e := c.Validate(); e["token"] == "" || e["chat"] == "" {
		t.Errorf("accepted %+v", c)
	}
}

func TestMessages(t *testing.T) {
	f := setup(t)
	f.add(1, engine.AlertDown)
	f.add(2, engine.AlertDown)
	f.drain()
	var slack, tg string
	for _, s := range f.sent() {
		if strings.HasPrefix(s.url, "https://hooks") {
			slack = s.body
		} else {
			tg = s.body
		}
	}
	if !strings.Contains(slack, `Checkout \u0026lt;!channel\u0026gt; \u0026amp; API is down: Status 503. Since 14:20 UTC.\nhttps://m.example/w/1/monitors/1`) {
		t.Errorf("Slack: %s", slack)
	}
	if !strings.Contains(tg, `Checkout \u003c!channel\u003e \u0026 API is down: Status 503. Since 14:20 UTC.`) || strings.Contains(tg, "parse_mode") {
		t.Errorf("Telegram: %s", tg)
	}
	now := time.Unix(t0, 0)
	for want, m := range map[string]message{
		"A has recovered. It was down for 6 min.":                    {kind: 2, monitor: "A", started: t0, ended: t0 + 360},
		"The certificate of A expires in 13 days, on 8 Jan 2027.":    {kind: 3, monitor: "A", certEnd: t0 + 13*86400 + 3600},
		"The certificate of A expires within a day, on 27 Dec 2026.": {kind: 3, monitor: "A", certEnd: t0 + 80000},
		"A is down: No response in time. Since 25 Dec 14:20 UTC.":    {kind: 1, monitor: "A", started: t0 - 86400, code: check.CodeTimeout},
	} {
		if got := m.text(now); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
}

func TestDeleteChannel(t *testing.T) {
	f := setup(t)
	f.exec("INSERT INTO monitor_channels VALUES(1,1,1)")
	f.add(1, engine.AlertDown)
	if err := f.Delete(ctx, 2, 1, f.now); err == nil {
		t.Error("deleted from another workspace")
	}
	if err := f.Delete(ctx, 1, 1, f.now); err != nil {
		t.Fatal(err)
	}
	f.drain()
	if _, next, done, msg := f.state(1); next != 0 || done == 0 || msg != "Channel deleted" || len(f.sent()) != 0 {
		t.Errorf("next %d, done %d, %q, sent %d", next, done, msg, len(f.sent()))
	}
	var name string
	var gone bool
	f.DB.R.QueryRow("SELECT name,config IS NULL AND NOT EXISTS(SELECT 1 FROM monitor_channels) FROM channels WHERE id=1").Scan(&name, &gone)
	if name != "Ops" || !gone {
		t.Errorf("name %q, erased %v", name, gone)
	}
}

func TestRunWakes(t *testing.T) {
	f := setup(t)
	c, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { f.Run(c); close(done) }()
	f.add(1, engine.AlertDown)
	f.Wake()
	for end := time.Now().Add(5 * time.Second); len(f.sent()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not sent")
		}
	}
	cancel()
	<-done
	if _, next, _, _ := f.state(1); next != 0 {
		t.Error("the result was lost on shutdown")
	}
}
