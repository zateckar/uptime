package alert

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"
)

const giveUp = 24 * time.Hour

// Outbox delivers alerts stored in the database. An alert with next_at set is
// waiting; done is the time it ended, and error is empty if it was delivered.
type Outbox struct {
	*Channels
	BaseURL string // address of this app, for links
	Client  *http.Client
	Now     func() time.Time

	once sync.Once
	wake chan struct{}
	mu   sync.Mutex
	busy map[int64]bool
	hold map[int64]time.Time // channels that asked us to slow down
}

var defaultClient = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func (o *Outbox) client() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return defaultClient
}

func (o *Outbox) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *Outbox) init() {
	o.once.Do(func() { o.wake, o.busy, o.hold = make(chan struct{}, 1), map[int64]bool{}, map[int64]time.Time{} })
}

// Wake looks for waiting alerts now.
func (o *Outbox) Wake() {
	o.init()
	select {
	case o.wake <- struct{}{}:
	default:
	}
}

// Test sends a message at once, without logging it.
func (o *Outbox) Test(ctx context.Context, c Channel) Outcome {
	return o.send(ctx, c, "This is a test message from your HTTP monitor. Alerts sent to this channel will appear here.")
}

func backoff(attempt int) time.Duration {
	if attempt > 7 {
		return time.Hour
	}
	return min(30*time.Second<<(attempt-1), time.Hour)
}

// Run delivers alerts until ctx ends.
func (o *Outbox) Run(ctx context.Context) error {
	o.init()
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		wait, err := o.dispatch(ctx, &wg)
		if err != nil && ctx.Err() == nil {
			log.Printf("alerts could not be read: %v", err)
			wait = 10 * time.Second
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		case <-o.wake:
			t.Stop()
		}
	}
}

// dispatch starts one sender per channel with due alerts, so a slow channel
// does not delay others. It returns the time until the next alert is due.
func (o *Outbox) dispatch(ctx context.Context, wg *sync.WaitGroup) (time.Duration, error) {
	// A recovery waits until the alert that said "down" has ended.
	rows, err := o.DB.R.QueryContext(ctx, `SELECT id,channel_id,next_at FROM alerts a WHERE next_at IS NOT NULL AND NOT EXISTS(
		SELECT 1 FROM alerts b WHERE b.outage_id=a.outage_id AND b.channel_id=a.channel_id AND b.id<a.id AND b.next_at IS NOT NULL) ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	o.mu.Lock()
	defer o.mu.Unlock()
	now, wait := o.now(), time.Hour
	due := map[int64][]int64{}
	for rows.Next() {
		var id, ch, next int64
		if err := rows.Scan(&id, &ch, &next); err != nil {
			return 0, err
		}
		at := time.Unix(next, 0)
		if h := o.hold[ch]; h.After(at) {
			at = h
		}
		if o.busy[ch] {
			continue // the sender wakes us when it ends
		}
		if d := at.Sub(now); d > 0 {
			wait = min(wait, d)
			continue
		}
		due[ch] = append(due[ch], id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for ch, ids := range due {
		o.busy[ch] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			failed := false
			for _, id := range ids {
				more, err := o.deliver(ctx, ch, id)
				if err != nil && ctx.Err() == nil {
					log.Printf("alert %d could not be updated: %v", id, err)
					failed = true
				}
				if !more || err != nil {
					break
				}
			}
			if failed { // do not repeat the same message in a tight loop
				select {
				case <-time.After(10 * time.Second):
				case <-ctx.Done():
				}
			}
			o.mu.Lock()
			delete(o.busy, ch)
			o.mu.Unlock()
			o.Wake()
		}()
	}
	return wait, nil
}

// deliver makes one attempt and stores the result. It reports whether the
// channel may be used again right away.
func (o *Outbox) deliver(ctx context.Context, channel, id int64) (bool, error) {
	c, err := o.scan(o.DB.R.QueryRowContext(ctx, channelSQL+"id=? AND deleted IS NULL", channel))
	if err == sql.ErrNoRows {
		return false, nil // deleted a moment ago, which also ended its alerts
	}
	if err != nil {
		return false, err
	}
	var m message
	var monitor int64
	var attempts int
	var deleted bool
	err = o.DB.R.QueryRowContext(ctx, `SELECT a.kind,m.name,m.id,m.deleted IS NOT NULL,coalesce(o.started,0),coalesce(o.ended,0),coalesce(o.code,0),coalesce(a.cert_end,0),a.created,a.attempts
		FROM alerts a JOIN monitors m ON m.id=a.monitor_id LEFT JOIN outages o ON o.id=a.outage_id WHERE a.id=? AND a.next_at IS NOT NULL`, id).
		Scan(&m.kind, &m.monitor, &monitor, &deleted, &m.started, &m.ended, &m.code, &m.certEnd, &m.created, &attempts)
	if err == sql.ErrNoRows {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	link := fmt.Sprintf("%s/w/%d/monitors/%d", o.BaseURL, c.Workspace, monitor)
	if deleted {
		link = fmt.Sprintf("%s/w/%d/incidents", o.BaseURL, c.Workspace)
	}
	r := o.send(ctx, c, m.text(o.now())+"\n"+link)
	if !r.OK && ctx.Err() != nil {
		return false, nil // shutting down: try again after the restart
	}

	now := o.now()
	attempts++
	var done, next any
	msg := any(r.Error)
	switch wait := max(backoff(attempts), r.RetryAfter); {
	case r.OK:
		done, msg = now.Unix(), nil
	case r.Permanent:
		done = now.Unix()
	case now.Add(wait).Unix() > m.created+int64(giveUp/time.Second):
		done, msg = now.Unix(), "Gave up after 24 hours. "+r.Error
	default:
		next = now.Add(wait).Unix()
	}
	if r.RetryAfter > 0 {
		o.mu.Lock()
		o.hold[channel] = now.Add(r.RetryAfter)
		o.mu.Unlock()
	}
	// Save even while shutting down, or the alert would be sent twice.
	_, err = o.DB.W.ExecContext(context.WithoutCancel(ctx), "UPDATE alerts SET attempts=?,code=?,error=?,done=?,next_at=? WHERE id=? AND next_at IS NOT NULL",
		attempts, r.Code, msg, done, next, id)
	return r.RetryAfter == 0, err
}
