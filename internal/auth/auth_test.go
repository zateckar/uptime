package auth

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"monitor/internal/secret"
	"monitor/internal/store"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }
func (c *clock) set(base time.Time)  { c.t = base }

var ctx = context.Background()

func setup(t *testing.T) (*Auth, *clock, string) {
	t.Helper()
	box, _ := secret.New(bytes.Repeat([]byte{1}, 32))
	path := filepath.Join(t.TempDir(), "x.db")
	db, err := store.Open(path, box)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	c := &clock{time.Unix(1_800_000_000, 0)}
	return &Auth{DB: db, Box: box, Now: c.now, Iterations: 1000}, c, path
}

const pw = "correct horse battery"

func hashed(t *testing.T, a *Auth, password string) Hash {
	t.Helper()
	h, err := a.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestLongNamesAreNotRemembered(t *testing.T) {
	a, _, _ := setup(t)
	if _, err := a.Login(ctx, strings.Repeat("x", 101), pw, "198.51.100.7", ""); err != ErrBadLogin {
		t.Error(err)
	}
	if len(a.attempts) != 0 {
		t.Error("a name nobody can have is kept in memory")
	}
}

func TestResetPassword(t *testing.T) {
	a, _, _ := setup(t)
	id := addUser(t, a, "alex")
	token, _ := a.StartSession(ctx, id, "test")
	fresh, err := a.ResetPassword(ctx, " Alex ")
	if err != nil || len(fresh) < 20 {
		t.Fatal(fresh, err)
	}
	if _, _, err := a.Session(ctx, token); err != ErrNoSession {
		t.Errorf("old session: %v", err)
	}
	if _, err := a.Login(ctx, "alex", pw, "198.51.100.7", ""); err != ErrBadLogin {
		t.Errorf("old password: %v", err)
	}
	if u, err := a.Login(ctx, "alex", fresh, "198.51.100.7", ""); err != nil || u.ID != id {
		t.Errorf("new password: %v", err)
	}
	if _, err := a.ResetPassword(ctx, "nobody"); err == nil {
		t.Error("reset the password of an unknown user")
	}
}

func addUser(t *testing.T, a *Auth, login string) int64 {
	t.Helper()
	var id int64
	if err := a.DB.Tx(ctx, func(tx *sql.Tx) (err error) {
		id, err = a.CreateLocal(tx, "User "+login, login, hashed(t, a, pw), false)
		return
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func addWorkspace(t *testing.T, a *Auth, owner int64) int64 {
	t.Helper()
	var id int64
	if err := a.DB.Tx(ctx, func(tx *sql.Tx) (err error) { id, err = a.CreateWorkspace(tx, "W", owner); return }); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestPassword(t *testing.T) {
	a, _, _ := setup(t)
	id := addUser(t, a, "Alex")
	var stored []byte
	a.DB.R.QueryRow("SELECT pw FROM users WHERE id=?", id).Scan(&stored)
	if len(stored) == 0 || bytes.HasPrefix(stored, []byte("v1$")) || bytes.Contains(stored, []byte("$1000$")) {
		t.Errorf("password hash is not encrypted: %q", stored)
	}
	if u, err := a.Login(ctx, "alex", pw, "198.51.100.7", ""); err != nil || u.ID != id {
		t.Errorf("login: %+v, %v", u, err)
	}
	if _, err := a.Login(ctx, "alex", pw+"x", "198.51.100.7", ""); err != ErrBadLogin {
		t.Errorf("wrong password: %v", err)
	}
	if _, err := a.Login(ctx, "nobody", pw, "198.51.100.7", ""); err != ErrBadLogin {
		t.Errorf("unknown user: %v", err)
	}
	_, err := a.HashPassword("elevenchars")
	if err != ErrWeakPassword {
		t.Errorf("short password: %v", err)
	}
	err = a.DB.Tx(ctx, func(tx *sql.Tx) error { _, err := a.CreateLocal(tx, "B", "ALEX", hashed(t, a, pw), false); return err })
	if err != ErrLoginTaken {
		t.Errorf("taken login: %v", err)
	}
	if (&Auth{}).iterations() != 600_000 {
		t.Error("default iteration count changed")
	}
}

func TestThrottle(t *testing.T) {
	a, c, _ := setup(t)
	addUser(t, a, "alex")
	for i := 0; i < 10; i++ {
		if _, err := a.Login(ctx, "alex", "wrong", "198.51.100.7", ""); err != ErrBadLogin {
			t.Fatalf("attempt %d: %v", i+1, err)
		}
	}
	if _, err := a.Login(ctx, "ALEX", pw, "198.51.100.7", ""); err != ErrThrottled {
		t.Errorf("11th attempt: %v", err)
	}
	c.add(15 * time.Minute)
	if _, err := a.Login(ctx, "alex", pw, "198.51.100.7", ""); err != nil {
		t.Errorf("after 15 minutes: %v", err)
	}
}

// A stranger must not be able to lock someone out, or to try many names.
func TestThrottleByAddress(t *testing.T) {
	a, _, _ := setup(t)
	addUser(t, a, "alex")
	for range 40 {
		a.Login(ctx, "alex", "wrong", "203.0.113.9", "")
	}
	if _, err := a.Login(ctx, "alex", pw, "198.51.100.7", ""); err != nil {
		t.Errorf("someone else's mistakes locked the user out: %v", err)
	}
	for range 100 { // signing in correctly is never limited
		if _, err := a.Login(ctx, "alex", pw, "198.51.100.8", ""); err != nil {
			t.Fatal(err)
		}
	}
	last := error(nil)
	for i := range 31 {
		_, last = a.Login(ctx, fmt.Sprint("name", i), "wrong", "203.0.113.10", "")
	}
	if last != ErrThrottled {
		t.Errorf("31st name from one address: %v", last)
	}
	for i := range 201 {
		_, last = a.Login(ctx, "alex", "wrong", fmt.Sprint("192.0.2.", i), "")
	}
	if last != ErrThrottled {
		t.Errorf("201 addresses guessing together: %v", last)
	}
	for i := range 61 {
		if ok := a.AllowAnonymous("203.0.113.9"); ok != (i < 60) {
			t.Fatalf("anonymous request %d: %v", i+1, ok)
		}
	}
}

func TestBusyAndPlainPasswords(t *testing.T) {
	a, _, _ := setup(t)
	if _, err := a.HashPassword("aaaaaaaabbbb"); err != ErrPlain {
		t.Error(err)
	}
}

func TestSessionExpiry(t *testing.T) {
	a, c, path := setup(t)
	id := addUser(t, a, "alex")
	start := c.t
	token, err := a.StartSession(ctx, id, "test")
	if err != nil {
		t.Fatal(err)
	}
	c.add(11*time.Hour + 59*time.Minute)
	if _, _, err := a.Session(ctx, token); err != nil {
		t.Errorf("at 11 h 59 min: %v", err)
	}
	c.add(12 * time.Hour)
	if _, _, err := a.Session(ctx, token); err != ErrNoSession {
		t.Errorf("idle for 12 h: %v", err)
	}
	c.set(start)
	token, _ = a.StartSession(ctx, id, "test")
	for c.t.Before(start.Add(sessionMax - 6*time.Hour)) {
		c.add(6 * time.Hour)
		if c.t.Before(start.Add(sessionMax)) {
			if _, _, err := a.Session(ctx, token); err != nil {
				t.Fatalf("used session at %v: %v", c.t.Sub(start), err)
			}
		}
	}
	c.set(start.Add(sessionMax))
	if _, _, err := a.Session(ctx, token); err != ErrNoSession {
		t.Errorf("after 7 days: %v", err)
	}
	a.DB.W.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	b, _ := os.ReadFile(path)
	if bytes.Contains(b, []byte(token)) {
		t.Error("the session token is in the database")
	}
}

func TestPasswordChangeRevokesOthers(t *testing.T) {
	a, _, _ := setup(t)
	id, other := addUser(t, a, "alex"), addUser(t, a, "sam")
	keep, _ := a.StartSession(ctx, id, "")
	gone, _ := a.StartSession(ctx, id, "")
	sam, _ := a.StartSession(ctx, other, "")
	if err := a.SetPassword(ctx, id, "wrong", pw+"2", HashToken(keep)); err == nil {
		t.Error("changed with a wrong current password")
	}
	if err := a.SetPassword(ctx, id, pw, pw+"2", HashToken(keep)); err != nil {
		t.Fatal(err)
	}
	for tok, want := range map[string]error{keep: nil, gone: ErrNoSession, sam: nil} {
		if _, _, err := a.Session(ctx, tok); err != want {
			t.Errorf("session: got %v, want %v", err, want)
		}
	}
	a.Revoke(ctx, id, HashToken(sam))
	if _, _, err := a.Session(ctx, sam); err != nil {
		t.Error("revoked another user's session")
	}
	a.Revoke(ctx, other, HashToken(sam))
	if _, _, err := a.Session(ctx, sam); err != ErrNoSession {
		t.Error("own session survived being revoked")
	}
}

func TestLastOwner(t *testing.T) {
	a, _, _ := setup(t)
	u1, u2 := addUser(t, a, "a1"), addUser(t, a, "a2")
	ws := addWorkspace(t, a, u1)
	for _, r := range []Role{Viewer, None} {
		if err := a.SetRole(ctx, ws, u1, r); err != ErrLastOwner {
			t.Errorf("set last owner to %v: %v", r, err)
		}
	}
	a.DB.W.Exec("INSERT INTO memberships VALUES(?,?,3)", ws, u2)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, u := range []int64{u1, u2} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = a.SetRole(ctx, ws, u, None) }()
	}
	wg.Wait()
	if (errs[0] == nil) == (errs[1] == nil) {
		t.Errorf("concurrent removals: %v", errs)
	}
	if err := a.SetRole(ctx, ws, 999, Viewer); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown member: %v", err)
	}
}

func TestSetupToken(t *testing.T) {
	a, _, _ := setup(t)
	old, _ := a.SetupToken(ctx)
	tok, _ := a.SetupToken(ctx)
	if a.CheckSetup(a.DB.R, old) || a.CheckSetup(a.DB.R, "") || !a.CheckSetup(a.DB.R, tok) {
		t.Error("only the newest token should work")
	}
	addUser(t, a, "alex")
	if a.CheckSetup(a.DB.R, tok) {
		t.Error("the token works after a user exists")
	}
	if tok, _ := a.SetupToken(ctx); tok != "" {
		t.Error("a token was issued after a user exists")
	}
}

// Many addresses guessing together must not lock out a browser that signed in
// before, nor use up its share of the CPU.
func TestKnownDevice(t *testing.T) {
	a, _, _ := setup(t)
	addUser(t, a, "alex")
	device := a.Device("Alex")
	for i := range 201 {
		a.Login(ctx, "alex", "wrong", fmt.Sprint("192.0.2.", i), "")
	}
	for name, d := range map[string]string{"none": "", "junk": "%%%", "another user's": a.Device("eva")} {
		if _, err := a.Login(ctx, "alex", pw, "198.51.100.7", d); err != ErrThrottled {
			t.Errorf("%s: %v", name, err)
		}
	}
	a.hashing <- struct{}{}
	a.hashing <- struct{}{}
	if _, err := a.Login(ctx, " ALEX ", pw, "198.51.100.7", device); err != nil {
		t.Errorf("known device: %v", err)
	}
	for range 10 {
		a.Login(ctx, "alex", "wrong", "198.51.100.7", device)
	}
	if _, err := a.Login(ctx, "alex", pw, "198.51.100.7", device); err != ErrThrottled {
		t.Errorf("a known device may guess without limit: %v", err)
	}
}

func TestStaleAttemptsAreDropped(t *testing.T) {
	a, c, _ := setup(t)
	for i := range 10_001 {
		a.AllowAnonymous(fmt.Sprint(i))
	}
	c.add(time.Hour)
	a.AllowAnonymous("x")
	if len(a.attempts) != 1 {
		t.Errorf("%d entries kept", len(a.attempts))
	}
}
