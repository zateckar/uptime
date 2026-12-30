// Package auth handles users, sessions, roles, invitations and single sign-on.
package auth

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"monitor/internal/secret"
	"monitor/internal/store"
)

var (
	ErrBadLogin     = errors.New("The user name or password is wrong.")
	ErrThrottled    = errors.New("Too many attempts. Wait 15 minutes and try again.")
	ErrBusy         = errors.New("The server is busy. Try again in a moment.")
	ErrPlain        = errors.New("This password is too easy to guess. Use more different characters.")
	ErrWeakPassword = errors.New("Use a password of at least 12 characters.")
	ErrLoginTaken   = errors.New("This user name is taken. Choose another one.")
	ErrLastOwner    = errors.New("A workspace needs at least one owner. Make someone else an owner first.")
	ErrNoSession    = errors.New("no session")
)

const (
	minPassword    = 12
	maxLogin       = 100
	throttleWindow = 15 * time.Minute

	// Attempts per window. A stranger who guesses is stopped by the first two.
	// The third slows down many addresses guessing together, and is high so
	// that nobody can easily lock someone else out.
	maxPerPair    = 10  // one user name from one address
	maxPerAddress = 30  // any user name from one address
	maxPerLogin   = 200 // one user name from anywhere
	maxAnonymous  = 60  // other requests without a session, per address

	hashWait = 10 * time.Second
)

type User struct {
	ID               int64
	Name, Login      string
	Email, TZ        string
	Admin, HasPasswd bool
}

// Cache only successfully resolved zone names. Locations are immutable.
var locations sync.Map

// Location returns the user's time zone.
func (u User) Location() *time.Location {
	if v, ok := locations.Load(u.TZ); ok {
		return v.(*time.Location)
	}
	if l, err := time.LoadLocation(u.TZ); err == nil {
		// Avoid retaining arbitrarily many spellings like Europe///Prague.
		if path.Clean(u.TZ) == u.TZ && !strings.Contains(u.TZ, "\\") {
			locations.Store(u.TZ, l)
		}
		return l
	}
	return time.UTC
}

type Auth struct {
	DB         *store.DB
	Box        *secret.Box
	Now        func() time.Time
	Iterations int // PBKDF2 rounds for new passwords; 600,000 when zero

	mu       sync.Mutex
	attempts map[string][]time.Time
	swept    time.Time
	hashing  chan struct{} // for strangers
	reserved chan struct{} // for people who signed in before
	once     sync.Once
}

func (a *Auth) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *Auth) iterations() int {
	if a.Iterations > 0 {
		return a.Iterations
	}
	return 600_000
}

// init is called before hashing is used.
func (a *Auth) init() {
	a.once.Do(func() { a.hashing, a.reserved = make(chan struct{}, 2), make(chan struct{}, 1) })
}

// derive limits parallel hashing, so sign-in attempts cannot use up the CPU.
func (a *Auth) derive(known bool, password string, salt []byte, iter int) ([]byte, error) {
	a.init()
	slots := a.hashing
	if known {
		slots = a.reserved
	}
	select {
	case slots <- struct{}{}:
	case <-time.After(hashWait):
		return nil, ErrBusy
	}
	defer func() { <-slots }()
	k, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	return k, err
}

// Hash is a hashed password that is not yet encrypted for its user.
type Hash struct{ s string }

// HashPassword checks and hashes a new password. It is slow, so call it
// before opening a transaction.
func (a *Auth) HashPassword(password string) (Hash, error) { return a.hash(false, password) }

func (a *Auth) hash(known bool, password string) (Hash, error) {
	if utf8.RuneCountInString(password) < minPassword {
		return Hash{}, ErrWeakPassword
	}
	different := map[rune]bool{}
	for _, r := range password {
		different[r] = true
	}
	if len(different) < 5 {
		return Hash{}, ErrPlain
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	iter := a.iterations()
	key, err := a.derive(known, password, salt, iter)
	if err != nil {
		return Hash{}, err
	}
	enc := base64.RawStdEncoding.EncodeToString
	return Hash{fmt.Sprintf("v1$%d$%s$%s", iter, enc(salt), enc(key))}, nil
}

func (a *Auth) seal(userID int64, h Hash) []byte {
	return a.Box.Seal("password", strconv.FormatInt(userID, 10), []byte(h.s))
}

func (a *Auth) verify(known bool, userID int64, sealed []byte, password string) (bool, error) {
	plain, err := a.Box.Open("password", strconv.FormatInt(userID, 10), sealed)
	if err != nil {
		return false, nil
	}
	p := strings.Split(string(plain), "$")
	if len(p) != 4 || p[0] != "v1" {
		return false, nil
	}
	iter, err1 := strconv.Atoi(p[1])
	salt, err2 := base64.RawStdEncoding.DecodeString(p[2])
	want, err3 := base64.RawStdEncoding.DecodeString(p[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return false, nil
	}
	key, err := a.derive(known, password, salt, iter)
	return err == nil && subtle.ConstantTimeCompare(key, want) == 1, err
}

// CreateLocal adds a user who signs in with a password.
func (a *Auth) CreateLocal(tx *sql.Tx, name, login string, h Hash, admin bool) (int64, error) {
	name, login = strings.TrimSpace(name), strings.TrimSpace(login)
	if name == "" || login == "" || len(name) > 100 || len(login) > maxLogin {
		return 0, errors.New("Enter a name and a user name of up to 100 characters.")
	}
	var taken bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM users WHERE login=?)", login).Scan(&taken); err != nil {
		return 0, err
	}
	if taken {
		return 0, ErrLoginTaken
	}
	r, err := tx.Exec("INSERT INTO users(name,login,admin,created) VALUES(?,?,?,?)", name, login, admin, a.now().Unix())
	if err != nil {
		return 0, err
	}
	id, _ := r.LastInsertId()
	_, err = tx.Exec("UPDATE users SET pw=? WHERE id=?", a.seal(id, h), id)
	return id, err
}

// Device returns a value for the browser of someone who signed in. With it,
// others who guess at the same user name cannot lock this person out.
func (a *Auth) Device(login string) string {
	return base64.RawURLEncoding.EncodeToString(a.Box.Seal("device", strings.ToLower(strings.TrimSpace(login)), nil))
}

func (a *Auth) knows(device, name string) bool {
	b, err := base64.RawURLEncoding.DecodeString(device)
	if err != nil {
		return false
	}
	_, err = a.Box.Open("device", name, b)
	return err == nil
}

// Login checks a password. Attempts are limited per address and user name.
// device is the value of Device that the browser kept, if any.
func (a *Auth) Login(ctx context.Context, login, password, address, device string) (User, error) {
	login = strings.TrimSpace(login)
	if len(login) > maxLogin { // nobody has such a name, so do not remember it
		return User{}, ErrBadLogin
	}
	name := strings.ToLower(login)
	known := a.knows(device, name)
	limits := []limit{{"address " + address, maxPerAddress}, {"pair " + address + " " + name, maxPerPair}}
	if !known {
		limits = append(limits, limit{"login " + name, maxPerLogin})
	}
	if !a.attempt(limits...) {
		return User{}, ErrThrottled
	}
	var id int64
	var pw []byte
	err := a.DB.R.QueryRowContext(ctx, "SELECT id,pw FROM users WHERE login=? AND pw IS NOT NULL", login).Scan(&id, &pw)
	if errors.Is(err, sql.ErrNoRows) {
		if _, err := a.derive(known, password, make([]byte, 16), a.iterations()); err != nil { // take as long as for a real user
			return User{}, err
		}
		return User{}, ErrBadLogin
	}
	if err != nil {
		return User{}, err
	}
	if ok, err := a.verify(known, id, pw, password); err != nil {
		return User{}, err
	} else if !ok {
		return User{}, ErrBadLogin
	}
	a.forgive(limits...)
	return a.User(ctx, id)
}

// AllowReveal limits failed attempts across all of this owner's workspaces.
func (a *Auth) AllowReveal(id int64, address string, valid bool) bool {
	limits := []limit{{fmt.Sprintf("reveal user %d", id), 10}, {"reveal address " + address, 30}}
	if !a.attempt(limits...) {
		return false
	}
	if valid {
		a.forgive(limits...)
	}
	return true
}

// AllowAnonymous limits other requests of people who are not signed in.
func (a *Auth) AllowAnonymous(address string) bool {
	return a.attempt(limit{"anonymous " + address, maxAnonymous})
}

type limit struct {
	key string
	max int
}

// forgive takes back the attempt just made, because it succeeded, and clears
// earlier mistakes of this person.
func (a *Auth) forgive(limits ...limit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, l := range limits {
		if v := a.attempts[l.key]; len(v) <= 1 || strings.HasPrefix(l.key, "pair ") {
			delete(a.attempts, l.key)
		} else {
			a.attempts[l.key] = v[:len(v)-1]
		}
	}
}

// attempt records an attempt and reports whether it may go ahead. An attempt
// refused by one limit does not count towards the others.
func (a *Auth) attempt(limits ...limit) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if a.attempts == nil {
		a.attempts = map[string][]time.Time{}
	}
	if len(a.attempts) > 10_000 && now.Sub(a.swept) > time.Minute { // drop stale names so the map stays small
		a.swept = now
		for k, v := range a.attempts {
			if now.Sub(v[len(v)-1]) > throttleWindow {
				delete(a.attempts, k)
			}
		}
	}
	for _, l := range limits {
		keep := a.attempts[l.key][:0]
		for _, t := range a.attempts[l.key] {
			if now.Sub(t) < throttleWindow {
				keep = append(keep, t)
			}
		}
		if len(keep) == 0 {
			delete(a.attempts, l.key)
			continue
		}
		a.attempts[l.key] = keep
		if len(keep) >= l.max {
			return false
		}
	}
	for _, l := range limits {
		a.attempts[l.key] = append(a.attempts[l.key], now)
	}
	return true
}

// SetPassword changes a password and ends all sessions except keep.
func (a *Auth) SetPassword(ctx context.Context, userID int64, old, new string, keep []byte) error {
	if utf8.RuneCountInString(new) < minPassword {
		return ErrWeakPassword
	}
	if !a.attempt(limit{fmt.Sprintf("change %d", userID), maxPerPair}) {
		return ErrThrottled
	}
	var pw []byte
	if err := a.DB.R.QueryRowContext(ctx, "SELECT pw FROM users WHERE id=? AND pw IS NOT NULL", userID).Scan(&pw); err != nil {
		return ErrBadLogin
	}
	if ok, err := a.verify(true, userID, pw, old); err != nil {
		return err
	} else if !ok {
		return errors.New("The current password is wrong.")
	}
	h, err := a.hash(true, new)
	if err != nil {
		return err
	}
	return a.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec("UPDATE users SET pw=? WHERE id=?", a.seal(userID, h), userID); err != nil {
			return err
		}
		_, err := tx.Exec("DELETE FROM sessions WHERE user_id=? AND hash<>?", userID, keep)
		return err
	})
}

// ResetPassword gives a local user a new random password and ends their sessions.
func (a *Auth) ResetPassword(ctx context.Context, login string) (string, error) {
	password := rand.Text()
	h, err := a.HashPassword(password)
	if err != nil {
		return "", err
	}
	return password, a.DB.Tx(ctx, func(tx *sql.Tx) error {
		var id int64
		err := tx.QueryRow("SELECT id FROM users WHERE login=? AND pw IS NOT NULL", strings.TrimSpace(login)).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("no user with a password has this user name")
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE users SET pw=? WHERE id=?", a.seal(id, h), id); err != nil {
			return err
		}
		_, err = tx.Exec("DELETE FROM sessions WHERE user_id=?", id)
		return err
	})
}

func (a *Auth) User(ctx context.Context, id int64) (u User, err error) {
	err = a.DB.R.QueryRowContext(ctx, "SELECT id,name,coalesce(login,''),coalesce(email,''),tz,admin,pw IS NOT NULL FROM users WHERE id=?", id).
		Scan(&u.ID, &u.Name, &u.Login, &u.Email, &u.TZ, &u.Admin, &u.HasPasswd)
	return
}
