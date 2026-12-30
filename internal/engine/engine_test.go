package engine

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"monitor/internal/check"
	"monitor/internal/monitors"
	"monitor/internal/probe"
	"monitor/internal/secret"
	"monitor/internal/store"
)

var ctx = context.Background()

const t0 = 1_800_000_000 - 1_800_000_000%86400 // midnight UTC

type fixture struct {
	*Engine
	t    testing.TB
	path string
	now  int64
	m    monitors.Monitor
}

func open(t testing.TB, path string) *store.DB {
	t.Helper()
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	db, err := store.Open(path, box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func (f *fixture) attach(db *store.DB) {
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	clock := func() time.Time { return time.Unix(f.now, 0) }
	f.Engine = &Engine{DB: db, Repo: &monitors.Repo{DB: db, Box: box, Now: clock}, Trends: &Trends{db}, Now: clock}
}

func setup(t testing.TB) *fixture {
	f := &fixture{t: t, path: filepath.Join(t.TempDir(), "x.db"), now: t0}
	f.attach(open(t, f.path))
	f.exec("INSERT INTO workspaces VALUES(1,'A',0); INSERT INTO channels(id,workspace_id,kind,name) VALUES(1,1,1,'a'),(2,1,2,'b')")
	f.m = monitors.Defaults()
	f.m.Workspace, f.m.Name, f.m.URL, f.m.Channels = 1, "Shop", "https://shop.example.com/", []int64{1, 2}
	if err := f.Repo.Save(ctx, &f.m, nil); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) exec(q string, args ...any) {
	f.t.Helper()
	if _, err := f.DB.W.Exec(q, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) count(q string) (n int) {
	f.t.Helper()
	if err := f.DB.R.QueryRow("SELECT count(*) FROM " + q).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return
}

func (f *fixture) result(code uint16) probe.Result {
	return probe.Result{Check: check.Check{At: f.now, Phases: [6]uint32{1, 2, 3, 4, 5, 0}, Code: code}}
}

func (f *fixture) record(code uint16) {
	f.t.Helper()
	f.now += 60
	if err := f.Record(ctx, f.m, f.result(code)); err != nil {
		f.t.Fatal(err)
	}
}

const bad = check.Failed | 503

func (f *fixture) last() ([]check.Check, error) {
	recent, err := f.Trends.LastBatch(ctx, []int64{f.m.ID}, 30, f.now)
	return recent[f.m.ID], err
}

// Compare the batched read with decoding all blocks, including cases with
// gaps, a selected subset, partial trailing records and a split at midnight.
func FuzzHistory(f *testing.F) {
	fix := setup(f)
	fix.exec("INSERT INTO workspaces VALUES(2,'Other',0)")
	for i := 2; i <= 3; i++ {
		m := fix.m
		m.ID, m.Workspace, m.Channels = 0, int64(i-1), nil
		if err := fix.Repo.Save(ctx, &m, nil); err != nil {
			f.Fatal(err)
		}
	}
	f.Add([]byte{1, 2, 40, 0, 1, 2, 0, 0, 0}, uint8(30))
	f.Add([]byte{0, 1, 10, 5, 0, 1, 11, 0, 2, 7, 0, 0}, uint8(12))
	f.Fuzz(func(t *testing.T, counts []byte, n uint8) {
		fix.t = t
		fix.exec("DELETE FROM recent")
		want := map[int64][]check.Check{}
		for i, k := range counts[:min(36, len(counts))] {
			id, h := int64(1+i%3), int64(t0/3600-11+i/3)
			if k == 0 {
				continue
			}
			var data []byte
			for j := 0; j < int(k%61); j++ {
				data = (check.Check{At: h*3600 + int64(j)*60, Code: uint16(200 + id)}).Append(data)
			}
			data = append(data, make([]byte, k%check.Size)...)
			fix.exec("INSERT INTO recent VALUES(?,?,?)", id, h, data)
			want[id] = append(want[id], check.Decode(h, data)...)
		}
		got, err := fix.Trends.LastBatch(ctx, []int64{1, 2}, int(n), t0+1800)
		if err != nil || len(got[3]) != 0 {
			t.Fatal(err)
		}
		for _, id := range []int64{1, 2} {
			all := want[id]
			if !slices.Equal(got[id], all[max(0, len(all)-int(n)):]) {
				t.Fatalf("history mismatch for monitor %d", id)
			}
		}
	})
}

func TestThresholdAndRecovery(t *testing.T) {
	f := setup(t)
	woken := 0
	f.Wake = func() { woken++ }
	f.record(200)
	f.record(bad)
	f.record(bad)
	if f.count("outages WHERE opened IS NULL AND fails=2") != 1 || f.count("alerts") != 0 {
		t.Fatal("before the threshold")
	}
	f.record(bad)
	if f.count("outages WHERE opened IS NOT NULL") != 1 || f.count("alerts WHERE kind=1 AND next_at IS NOT NULL") != 2 || woken != 1 {
		t.Fatal("at the threshold")
	}
	f.record(check.Failed | check.CodeTimeout)
	if f.count("alerts") != 2 || f.count("outages WHERE fails=4 AND code=33271") != 1 {
		t.Error("after the threshold: a new alert, or the cause changed")
	}
	f.record(200)
	if f.count("outages WHERE ended IS NULL") != 0 || f.count("alerts WHERE kind=2") != 2 {
		t.Error("recovery")
	}
	f.record(bad)
	f.record(200)
	if f.count("alerts") != 4 || f.count("outages WHERE ended IS NOT NULL AND opened IS NULL") != 1 {
		t.Error("a short failure sent alerts")
	}
	o, _ := f.OutagesSince(ctx, f.m.ID, 0)
	if o[0].Started != t0+120 || o[0].Ended != t0+360 {
		t.Errorf("outage times %+v", o[0])
	}
}

func TestAtomic(t *testing.T) {
	f := setup(t)
	f.record(bad)
	f.record(bad)
	f.exec("CREATE TRIGGER fail BEFORE INSERT ON alerts BEGIN SELECT raise(ABORT,'disk'); END")
	f.now += 60
	if err := f.Record(ctx, f.m, f.result(bad)); err == nil {
		t.Fatal("no error")
	}
	cs, _ := f.last()
	if len(cs) != 2 || f.count("outages WHERE opened IS NOT NULL OR fails<>2") != 0 {
		t.Error("part of a failed transaction was kept")
	}
	f.exec("DROP TRIGGER fail")
	f.record(bad)
	if f.count("alerts") != 2 {
		t.Error("the alert was lost")
	}
}

func TestRestartDuringOutage(t *testing.T) {
	f := setup(t)
	f.record(bad)
	f.record(bad)
	for i := 0; i < 3; i++ {
		f.DB.Close()
		f.attach(open(t, f.path))
		f.record(bad)
	}
	if f.count("outages") != 1 || f.count("alerts") != 2 || f.count("outages WHERE fails=5") != 1 {
		t.Error("a restart opened another incident")
	}
}

func TestAppOffAfterOneFailure(t *testing.T) {
	for _, rolled := range []bool{false, true} {
		f := setup(t)
		f.record(200)
		f.record(bad)
		f.record(bad)
		stopped := f.now
		f.now += 3 * 86400
		if rolled { // maintenance has already removed the old checks
			f.Trends.Roll(ctx, f.now)
		}
		f.record(bad)
		if f.count("alerts") != 0 || f.count("outages WHERE opened IS NOT NULL") != 0 {
			t.Fatal("failures from before and after the stop were added up")
		}
		o, _ := f.OutagesSince(ctx, f.m.ID, 0)
		if len(o) != 2 || o[0].Ended != stopped+60 || o[1].Started != f.now || o[1].Fails != 1 {
			t.Errorf("rolled %v: %+v", rolled, o)
		}
	}
}

func TestAppOffDuringIncident(t *testing.T) {
	f := setup(t)
	for range 3 {
		f.record(bad)
	}
	f.now += 3 * 86400
	f.record(bad)
	f.record(200)
	if f.count("outages") != 1 || f.count("alerts WHERE kind=1") != 2 || f.count("alerts WHERE kind=2") != 2 {
		t.Error("an incident should last until the next passing check")
	}
}

func TestMarkGaps(t *testing.T) {
	mk := func(ns ...int) (bs []Bucket) {
		for i, n := range ns {
			bs = append(bs, Bucket{Start: t0 + int64(i)*900, End: t0 + int64(i+1)*900, N: n})
		}
		return
	}
	marks := func(bs []Bucket) (s string) {
		for _, b := range bs {
			s += map[bool]string{true: "x", false: "."}[b.Gap]
		}
		return
	}
	for _, c := range []struct {
		every int
		now   int64
		ns    []int
		want  string
	}{
		{60, t0 + 4500, []int{0, 15, 0, 0, 15}, "..xx."},
		{3600, t0 + 5400, []int{1, 0, 0, 0, 1, 0}, "......"}, // hourly checks leave empty periods
		{3600, t0 + 9900, []int{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, ".xxxxxxxxx."},
		{60, t0 + 910, []int{15, 0}, ".."}, // the current period has only just begun
	} {
		bs := mk(c.ns...)
		MarkGaps(bs, c.every, c.now)
		if got := marks(bs); got != c.want {
			t.Errorf("every %d, %v: %s, want %s", c.every, c.ns, got, c.want)
		}
	}
}

func TestPauseDuringOutage(t *testing.T) {
	f := setup(t)
	for i := 0; i < 3; i++ {
		f.record(bad)
	}
	if err := f.Pause(ctx, 1, f.m.ID, true); err != nil {
		t.Fatal(err)
	}
	if f.count("outages WHERE ended IS NOT NULL AND by_pause=1") != 1 || f.count("alerts WHERE kind=2") != 0 || f.count("alerts WHERE next_at IS NOT NULL") != 2 {
		t.Error("pausing should end the outage quietly and keep the pending alert")
	}
	f.record(bad)
	if cs, _ := f.last(); len(cs) != 3 {
		t.Error("a result was recorded for a paused monitor")
	}
	if err := f.Pause(ctx, 2, f.m.ID, false); err != monitors.ErrNotFound {
		t.Errorf("resumed from another workspace: %v", err)
	}
	f.Pause(ctx, 1, f.m.ID, false)
	f.record(200)
	if f.count("alerts WHERE kind=2") != 0 {
		t.Error("false recovery alert after resuming")
	}
}

func TestStaleResult(t *testing.T) {
	f := setup(t)
	n := f.m
	n.URL = "https://new.example.com/"
	f.Repo.Save(ctx, &n, nil)
	f.record(bad) // still the old settings
	if f.count("outages") != 0 || f.count("recent") != 0 {
		t.Error("a result of the old settings was recorded")
	}
	n.URL = f.m.URL
	if err := f.Repo.Save(ctx, &n, nil); err != nil {
		t.Fatal(err)
	}
	f.record(bad) // same settings, but from before both edits
	if f.count("recent") != 0 {
		t.Fatal("an old result survived a change and revert")
	}
	f.m = n
	n.Headers = []monitors.Header{{Name: "Authorization", Value: "new"}}
	f.Repo.Save(ctx, &n, nil)
	f.record(bad) // still the old token
	if f.count("outages") != 0 || f.count("recent") != 0 {
		t.Error("a result of the old header values was recorded")
	}
	f.m = n
	f.record(200)
	if f.count("recent") != 1 {
		t.Error("a result of the new header values was dropped")
	}
	f.Repo.Delete(ctx, 1, n.ID)
	f.record(bad)
	if f.count("outages") != 0 {
		t.Error("a result was recorded for a deleted monitor")
	}
}

func TestCertWarnings(t *testing.T) {
	f := setup(t)
	send := func(fp byte, left time.Duration, msg string) {
		r := f.result(200)
		r.Cert = &probe.Cert{NotAfter: time.Unix(f.now, 0).Add(left), Fingerprint: [32]byte{fp}, Error: msg}
		if err := f.Record(ctx, f.m, r); err != nil {
			t.Fatal(err)
		}
	}
	const day = 24 * time.Hour
	send(1, 14*day+time.Minute, "")
	if f.count("alerts") != 0 {
		t.Fatal("warned too early")
	}
	for i := 0; i < 100; i++ {
		send(1, 14*day, "")
	}
	if n := f.count("alerts WHERE kind=3"); n != 2 {
		t.Fatalf("%d warnings, want one per channel", n)
	}
	f.exec("INSERT INTO channels(id,workspace_id,kind,name) VALUES(3,1,1,'c'); INSERT INTO monitor_channels VALUES(1,1,3)")
	send(1, 13*day, "")
	send(1, 13*day, "")
	if n := f.count("alerts WHERE kind=3"); n != 3 {
		t.Errorf("%d warnings after adding a channel, want 3", n)
	}
	send(2, 5*day, "")
	if n := f.count("alerts WHERE kind=3"); n != 6 {
		t.Errorf("%d warnings after renewal, want 6", n)
	}
	send(3, -day, "Expired or not yet valid")
	f.record(check.Failed | check.CodeConnect) // no certificate seen
	if f.count("certificates WHERE error<>'' AND fingerprint=x'03"+string(bytes.Repeat([]byte("00"), 31))+"'") != 1 {
		t.Error("the expired certificate was not kept")
	}
}

func fill(f *fixture, from, to, every int64) {
	f.t.Helper()
	err := f.DB.Tx(ctx, func(tx *sql.Tx) error {
		for at := from; at < to; at += every {
			if err := f.Trends.Append(ctx, tx, f.m.ID, check.Check{At: at, Phases: [6]uint32{0, 0, 0, 10}, Code: 200}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
}

func TestRollAfterLongStop(t *testing.T) {
	f := setup(t)
	fill(f, t0, t0+86400, 300)
	now := int64(t0 + 4*86400) // the app was off for three days
	for i := 0; i < 2; i++ {
		if err := f.Trends.Roll(ctx, now); err != nil {
			t.Fatal(err)
		}
		for tier, want := range []int{0, 0, 0, 0, 24, 8} {
			if n := f.count("trend WHERE tier=" + string(rune('0'+tier))); n != want {
				t.Errorf("run %d, tier %d: %d rows, want %d", i, tier, n, want)
			}
		}
	}
	if f.count("recent") != 24 {
		t.Error("four-day-old checks must remain available for zoom")
	}
	bs, err := f.Trends.Buckets(ctx, f.m.ID, Ranges[1], now)
	if err != nil {
		t.Fatal(err)
	}
	full, empty := 0, 0
	for _, b := range bs {
		if b.N == 3 && b.P95 != nil && b.P95[check.TTFB] == 10 {
			full++
		} else if b.N == 0 && b.P95 == nil {
			empty++
		}
	}
	if full != 96 || full+empty != len(bs) || f.count("outages") != 0 {
		t.Errorf("%d full, %d empty of %d; a gap must not be an outage", full, empty, len(bs))
	}
}

func TestUnfinishedBucket(t *testing.T) {
	f := setup(t)
	fill(f, t0, t0+3600, 60)
	now := int64(t0 + 3600)
	f.Trends.Roll(ctx, now)
	bs, _ := f.Trends.Buckets(ctx, f.m.ID, Ranges[3], now)
	if b := bs[len(bs)-1]; b.Start != t0 || b.N != 60 {
		t.Errorf("today: %+v", b)
	}
	if f.count("trend") != 0 {
		t.Error("an unfinished period was saved")
	}
}

func TestFirstCheckSurvivesRollup(t *testing.T) {
	f := setup(t)
	const first = t0 + 19*3600 + 37
	fill(f, first, first+600, 60)
	for _, now := range []int64{first + 600, first + 8*86400} {
		if err := f.Trends.Roll(ctx, now); err != nil {
			t.Fatal(err)
		}
		if now > first+86400 && f.count("recent") != 0 {
			t.Fatal("expected only stored summaries")
		}
		for _, rg := range Ranges {
			if first < now-rg.Span {
				continue
			}
			bs, err := f.Trends.Buckets(ctx, f.m.ID, rg, now)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, b := range bs {
				if b.N == 0 {
					continue
				}
				if n == 0 && (b.Start != first || b.End != (first/rg.Step+1)*rg.Step) {
					t.Fatalf("%s: %+v", rg.Name, b)
				}
				n += b.N
			}
			if n != 10 {
				t.Fatalf("%s: got %d checks", rg.Name, n)
			}
		}
	}
}

func TestRetention(t *testing.T) {
	f := setup(t)
	now := int64(t0 + 200*86400)
	f.exec("INSERT INTO outages(id,monitor_id,started,ended,opened,fails,code) VALUES(1,1,5,6,NULL,1,1),(2,1,5,6,6,3,1)")
	f.exec("INSERT INTO alerts(monitor_id,channel_id,outage_id,kind,created,done) VALUES(1,1,2,1,5,6)")
	for tier, age := range map[int]int64{1: 7, 2: 30, 3: 90} {
		f.exec("INSERT INTO trend VALUES(1,?,?,1,0,NULL),(1,?,?,1,0,NULL)", tier, now-(age+2)*86400, tier, now-(age-1)*86400)
	}
	fill(f, now-170*3600, now, 600)
	if err := f.Trends.Roll(ctx, now); err != nil {
		t.Fatal(err)
	}
	if f.count("outages") != 1 || f.count("alerts") != 1 {
		t.Error("incidents and alerts must be kept, short failures dropped after 90 days")
	}
	if f.count("trend WHERE n=1") != 3 {
		t.Error("trend retention")
	}
	if n := f.count("recent"); n != 168 {
		t.Errorf("%d hours of checks kept, want 168", n)
	}
}

func TestAAAASuppressionUntilSave(t *testing.T) {
	f := setup(t)
	old := f.m
	r := f.result(200)
	r.SkipAAAA = "shop.example.com\n"
	if err := f.Record(ctx, old, r); err != nil {
		t.Fatal(err)
	}
	f.DB.Close()
	f.attach(open(t, f.path))
	m, err := f.Repo.ActiveOne(ctx, old.ID)
	if err != nil || m.SkipAAAA != r.SkipAAAA {
		t.Fatal("missing after reopen", m.SkipAAAA, err)
	}
	if err := f.Repo.Save(ctx, &m, nil); err != nil {
		t.Fatal(err)
	}
	if m.SkipAAAA != "" {
		t.Fatal("save retained state")
	}
	if err := f.Record(ctx, old, r); err != nil {
		t.Fatal(err)
	}
	m, err = f.Repo.ActiveOne(ctx, old.ID)
	if err != nil || m.SkipAAAA != "" {
		t.Fatal("stale check undid save", m.SkipAAAA, err)
	}
}

func TestStorageBudget(t *testing.T) {
	if testing.Short() {
		t.Skip()
	}
	f := setup(t)
	const n = 100
	err := f.DB.Tx(ctx, func(tx *sql.Tx) error {
		for i := 2; i <= n; i++ {
			if _, err := tx.Exec("INSERT INTO monitors SELECT ?,workspace_id,name,url,method,every,timeout,expect,keyword,redirects,threshold,cert_days,domain,created,paused,deleted,first_check,NULL,revision,skip_aaaa FROM monitors WHERE id=1", i); err != nil {
				return err
			}
		}
		// Full week of minute samples plus two expired hours.
		for h := int64(0); h < 170; h++ {
			for id := 1; id <= n; id++ {
				var b []byte
				for s := int64(0); s < 3600; s += 60 {
					b = check.Check{At: s, Phases: [6]uint32{9, 9, 9, 9, 9, 0}, Code: 200}.Append(b)
				}
				if _, err := tx.Exec("INSERT INTO recent VALUES(?,?,?)", id, t0/3600+h, b); err != nil {
					return err
				}
			}
		}
		for id := 1; id <= n; id++ {
			for _, r := range Ranges[2:4] {
				for at := t0 - r.Span; at < t0; at += r.Step {
					if _, err := tx.Exec("INSERT INTO trend VALUES(?,?,?,60,0,?)", id, r.Tier, at, make([]byte, 48)); err != nil {
						return err
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Trends.Roll(ctx, t0+170*3600); err != nil {
		t.Fatal(err)
	}
	f.exec("PRAGMA wal_checkpoint(TRUNCATE)")
	st, _ := os.Stat(f.path)
	mb := float64(st.Size()) / (1 << 20)
	t.Logf("%.2f MB for %d monitors", mb, n)
	if mb > 40 {
		t.Error("over the 40 MiB budget for seven days of raw data and full trends")
	}
}

func TestScheduler(t *testing.T) {
	f := setup(t)
	f.Now = nil
	var running, peak, runs atomic.Int32
	release := make(chan struct{})
	f.Probe = func(c context.Context, m monitors.Monitor) probe.Result {
		if n := running.Add(1); n > peak.Load() {
			peak.Store(n)
		}
		runs.Add(1)
		select {
		case <-release:
		case <-c.Done():
		}
		running.Add(-1)
		return probe.Result{Check: check.Check{At: time.Now().Unix(), Code: 200}}
	}
	c, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); f.Run(c) }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(2 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting: %s", what)
			}
		}
	}
	f.Reload(f.m.ID)
	until("first run", func() bool { return runs.Load() == 1 })
	for i := 0; i < 5; i++ {
		f.CheckNow(f.m.ID)
	}
	time.Sleep(30 * time.Millisecond)
	if runs.Load() != 1 {
		t.Error("a monitor ran twice at once")
	}
	release <- struct{}{}
	until("run again once", func() bool { return runs.Load() == 2 })
	f.Pause(ctx, 1, f.m.ID, true)
	f.Pause(ctx, 1, f.m.ID, false)
	time.Sleep(30 * time.Millisecond)
	if runs.Load() != 2 {
		t.Error("pausing and resuming started a second check beside the first")
	}
	release <- struct{}{}
	until("a check after resuming", func() bool { return runs.Load() == 3 })
	f.Pause(ctx, 1, f.m.ID, true)
	release <- struct{}{}
	until("the paused monitor is forgotten", func() bool { f.mu.Lock(); defer f.mu.Unlock(); return len(f.jobs) == 0 })
	cancel()
	wg.Wait()
	if peak.Load() != 1 {
		t.Errorf("%d parallel checks of one monitor", peak.Load())
	}
	if cs, _ := f.last(); len(cs) != 2 {
		t.Errorf("%d results, want 2: a check cut off by shutdown is not a result", len(cs))
	}
}

// Someone may press the button before the scheduler has loaded its list.
func TestCheckNowDuringStart(t *testing.T) {
	f := setup(t)
	f.exec("UPDATE monitors SET every=86400")
	f.Now = nil
	ran := make(chan struct{}, 9)
	f.Probe = func(context.Context, monitors.Monitor) probe.Result {
		ran <- struct{}{}
		return probe.Result{Check: check.Check{At: time.Now().Unix(), Code: 200}}
	}
	f.CheckNow(f.m.ID)
	c, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { f.Run(c); close(done) }()
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Error("the check was lost")
	}
	cancel()
	<-done
}

func TestSlot(t *testing.T) {
	now := time.Unix(t0+17, 0)
	seen := map[time.Time]bool{}
	for id := int64(1); id <= 100; id++ {
		s := slot(id, time.Minute, now)
		if d := s.Sub(now); d <= 0 || d > time.Minute {
			t.Fatalf("monitor %d is due in %v", id, d)
		}
		if n := slot(id, time.Minute, s); n.Sub(s) != time.Minute {
			t.Fatalf("next slot after %v", n.Sub(s))
		}
		seen[s.Truncate(time.Second)] = true
	}
	if len(seen) < 40 {
		t.Errorf("100 monitors share %d seconds", len(seen))
	}
}
