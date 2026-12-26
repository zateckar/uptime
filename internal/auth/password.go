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
	ErrThrottled    = errors.New("Too many attempts for this user name. Wait 15 minutes and try again.")
	ErrWeakPassword = errors.New("Use a password of at least 12 characters.")
	ErrLoginTaken   = errors.New("This user name is taken. Choose another one.")
	ErrLastOwner    = errors.New("A workspace needs at least one owner. Make someone else an owner first.")
	ErrNoSession    = errors.New("no session")
)

const (
	minPassword    = 12
	maxLogin       = 100
	throttleWindow = 15 * time.Minute
	throttleMax    = 10
)

type User struct {
	ID               int64
	Name, Login      string
	Email, TZ        string
	Admin, HasPasswd bool
}

// Location returns the user's time zone.
func (u User) Location() *time.Location {
	if l, err := time.LoadLocation(u.TZ); err == nil {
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
	hashing  chan struct{}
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

// derive limits parallel hashing, so sign-in attempts cannot use up the CPU.
func (a *Auth) derive(password string, salt []byte, iter int) []byte {
	a.once.Do(func() { a.hashing = make(chan struct{}, 2) })
	a.hashing <- struct{}{}
	defer func() { <-a.hashing }()
	k, err := pbkdf2.Key(sha256.New, password, salt, iter, 32)
	if err != nil {
		panic(err)
	}
	return k
}

// Hash is a hashed password that is not yet encrypted for its user.
type Hash struct{ s string }

// HashPassword checks and hashes a new password. It is slow, so call it
// before opening a transaction.
func (a *Auth) HashPassword(password string) (Hash, error) {
	if utf8.RuneCountInString(password) < minPassword {
		return Hash{}, ErrWeakPassword
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	iter := a.iterations()
	enc := base64.RawStdEncoding.EncodeToString
	return Hash{fmt.Sprintf("v1$%d$%s$%s", iter, enc(salt), enc(a.derive(password, salt, iter)))}, nil
}

func (a *Auth) seal(userID int64, h Hash) []byte {
	return a.Box.Seal("password", strconv.FormatInt(userID, 10), []byte(h.s))
}

func (a *Auth) verify(userID int64, sealed []byte, password string) bool {
	plain, err := a.Box.Open("password", strconv.FormatInt(userID, 10), sealed)
	if err != nil {
		return false
	}
	p := strings.Split(string(plain), "$")
	if len(p) != 4 || p[0] != "v1" {
		return false
	}
	iter, err1 := strconv.Atoi(p[1])
	salt, err2 := base64.RawStdEncoding.DecodeString(p[2])
	want, err3 := base64.RawStdEncoding.DecodeString(p[3])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	return subtle.ConstantTimeCompare(a.derive(password, salt, iter), want) == 1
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

// Login checks a password. Failures are counted per user name.
func (a *Auth) Login(ctx context.Context, login, password string) (User, error) {
	login = strings.TrimSpace(login)
	if len(login) > maxLogin { // nobody has such a name, so do not remember it
		return User{}, ErrBadLogin
	}
	key := strings.ToLower(login)
	if !a.attempt(key) {
		return User{}, ErrThrottled
	}
	var id int64
	var pw []byte
	err := a.DB.R.QueryRowContext(ctx, "SELECT id,pw FROM users WHERE login=? AND pw IS NOT NULL", login).Scan(&id, &pw)
	if errors.Is(err, sql.ErrNoRows) {
		a.derive(password, make([]byte, 16), a.iterations()) // take as long as for a real user
		return User{}, ErrBadLogin
	}
	if err != nil {
		return User{}, err
	}
	if !a.verify(id, pw, password) {
		return User{}, ErrBadLogin
	}
	a.mu.Lock()
	delete(a.attempts, key)
	a.mu.Unlock()
	return a.User(ctx, id)
}

// attempt records a sign-in attempt and reports whether it may go ahead.
func (a *Auth) attempt(key string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	if a.attempts == nil {
		a.attempts = map[string][]time.Time{}
	}
	if len(a.attempts) > 10_000 { // drop stale names so the map stays small
		for k, v := range a.attempts {
			if now.Sub(v[len(v)-1]) > throttleWindow {
				delete(a.attempts, k)
			}
		}
	}
	keep := a.attempts[key][:0]
	for _, t := range a.attempts[key] {
		if now.Sub(t) < throttleWindow {
			keep = append(keep, t)
		}
	}
	if len(keep) >= throttleMax {
		a.attempts[key] = keep
		return false
	}
	a.attempts[key] = append(keep, now)
	return true
}

// SetPassword changes a password and ends all sessions except keep.
func (a *Auth) SetPassword(ctx context.Context, userID int64, old, new string, keep []byte) error {
	if utf8.RuneCountInString(new) < minPassword {
		return ErrWeakPassword
	}
	if !a.attempt(fmt.Sprintf("\x00id%d", userID)) {
		return ErrThrottled
	}
	var pw []byte
	if err := a.DB.R.QueryRowContext(ctx, "SELECT pw FROM users WHERE id=? AND pw IS NOT NULL", userID).Scan(&pw); err != nil {
		return ErrBadLogin
	}
	if !a.verify(userID, pw, old) {
		return errors.New("The current password is wrong.")
	}
	h, err := a.HashPassword(new)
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
