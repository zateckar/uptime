package engine

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"monitor/internal/monitors"
)

const workers = 32

type job struct {
	every          time.Duration
	due            time.Time
	running, again bool
	removed        bool // forget it when its running check ends
}

type sched struct {
	mu   sync.Mutex
	jobs map[int64]*job
	wake chan struct{}
	once sync.Once
}

func (e *Engine) init() {
	e.once.Do(func() { e.jobs, e.wake = map[int64]*job{}, make(chan struct{}, 1) })
}

func (e *Engine) poke() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// slot returns the next time a monitor is due. The offset within the interval
// depends only on the ID, which spreads monitors evenly and survives restarts.
func slot(id int64, every time.Duration, after time.Time) time.Time {
	offset := time.Duration(uint64(id)*0x9E3779B97F4A7C15%uint64(every/time.Millisecond)) * time.Millisecond
	t := after.Truncate(every).Add(offset)
	for !t.After(after) {
		t = t.Add(every)
	}
	return t
}

// Run checks monitors until ctx ends, then waits for running checks to stop.
func (e *Engine) Run(ctx context.Context) error {
	e.init()
	list, err := e.Repo.Schedule(ctx, 0)
	if err != nil {
		return err
	}
	e.mu.Lock()
	for id, interval := range list {
		if e.jobs[id] == nil {
			every := time.Duration(interval) * time.Second
			e.jobs[id] = &job{every: every, due: slot(id, every, e.now())}
		}
	}
	e.mu.Unlock()

	var wg sync.WaitGroup
	defer wg.Wait()
	limit := make(chan struct{}, workers)
	for {
		wait := time.Hour
		e.mu.Lock()
		now := e.now()
		for id, j := range e.jobs {
			if j.running {
				continue
			}
			if d := j.due.Sub(now); d > 0 {
				wait = min(wait, d)
				continue
			}
			j.running = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer e.finish(id)
				select {
				case limit <- struct{}{}:
					defer func() { <-limit }()
					e.check(ctx, id)
				case <-ctx.Done():
				}
			}()
		}
		e.mu.Unlock()
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		case <-e.wake:
			t.Stop()
		}
	}
}

func (e *Engine) check(ctx context.Context, id int64) {
	m, err := e.Repo.ActiveOne(ctx, id)
	if err == nil {
		r := e.Probe(ctx, m)
		if ctx.Err() != nil {
			return // shutting down: the result says nothing about the site
		}
		err = e.Record(ctx, m, r)
	}
	if err != nil && ctx.Err() == nil && !errors.Is(err, monitors.ErrNotFound) {
		log.Printf("check of monitor %d was not saved: %v", id, err)
	}
}

func (e *Engine) finish(id int64) {
	e.mu.Lock()
	if j := e.jobs[id]; j != nil {
		j.running = false
		if j.removed {
			delete(e.jobs, id)
		}
		j.due = slot(id, j.every, e.now())
		if j.again {
			j.again, j.due = false, e.now()
		}
	}
	e.mu.Unlock()
	e.poke()
}

// CheckNow runs an active monitor as soon as possible.
func (e *Engine) CheckNow(id int64) {
	e.init()
	e.mu.Lock()
	if e.jobs[id] == nil { // the list is still loading
		e.mu.Unlock()
		e.Reload(id)
		return
	}
	if j := e.jobs[id]; !j.removed {
		if j.running {
			j.again = true
		} else {
			j.due = e.now()
		}
	}
	e.mu.Unlock()
	e.poke()
}

// Reload applies changed settings and checks at once.
func (e *Engine) Reload(id int64) {
	e.init()
	e.mu.Lock() // before reading, so the newest settings win
	intervals, err := e.Repo.Schedule(context.Background(), id)
	j := e.jobs[id]
	switch {
	case err == nil && intervals[id] == 0:
		if j != nil && j.running {
			j.removed, j.again = true, false // never two checks at once, even if it resumes now
		} else {
			delete(e.jobs, id)
		}
	case err != nil:
		log.Printf("reload monitor %d: %v", id, err)
	default:
		if j == nil {
			j = &job{}
			e.jobs[id] = j
		}
		j.removed, j.every = false, time.Duration(intervals[id])*time.Second
		j.again, j.due = j.running, e.now()
	}
	e.mu.Unlock()
	e.poke()
}
