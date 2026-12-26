package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"time"
)

const (
	sessionIdle = 12 * time.Hour
	sessionMax  = 7 * 24 * time.Hour
)

// NewToken returns 256 random bits and their hash. Only the hash is stored.
func NewToken() (string, []byte) {
	b := make([]byte, 32)
	rand.Read(b)
	t := base64.RawURLEncoding.EncodeToString(b)
	return t, HashToken(t)
}

func HashToken(t string) []byte {
	h := sha256.Sum256([]byte(t))
	return h[:]
}

func (a *Auth) StartSession(ctx context.Context, userID int64, agent string) (string, error) {
	token, hash := NewToken()
	now := a.now().Unix()
	if len(agent) > 200 {
		agent = agent[:200]
	}
	_, err := a.DB.W.ExecContext(ctx, "INSERT INTO sessions VALUES(?,?,?,?,?)", hash, userID, now, now, agent)
	return token, err
}

// Session returns the user a token belongs to and the session's hash.
func (a *Auth) Session(ctx context.Context, token string) (User, []byte, error) {
	if token == "" {
		return User{}, nil, ErrNoSession
	}
	hash, now := HashToken(token), a.now()
	var id, seen int64
	err := a.DB.R.QueryRowContext(ctx, "SELECT user_id,seen FROM sessions WHERE hash=? AND seen>? AND created>?",
		hash, now.Add(-sessionIdle).Unix(), now.Add(-sessionMax).Unix()).Scan(&id, &seen)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, nil, ErrNoSession
	}
	if err != nil {
		return User{}, nil, err
	}
	if now.Unix()-seen >= 60 {
		if _, err := a.DB.W.ExecContext(ctx, "UPDATE sessions SET seen=? WHERE hash=?", now.Unix(), hash); err != nil {
			return User{}, nil, err
		}
	}
	u, err := a.User(ctx, id)
	return u, hash, err
}

type SessionInfo struct {
	Hash          []byte
	Created, Seen int64
	Agent         string
}

func (a *Auth) Sessions(ctx context.Context, userID int64) (out []SessionInfo, err error) {
	now := a.now()
	rows, err := a.DB.R.QueryContext(ctx, "SELECT hash,created,seen,coalesce(agent,'') FROM sessions WHERE user_id=? AND seen>? AND created>? ORDER BY seen DESC",
		userID, now.Add(-sessionIdle).Unix(), now.Add(-sessionMax).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s SessionInfo
		if err := rows.Scan(&s.Hash, &s.Created, &s.Seen, &s.Agent); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// Revoke ends one of the user's own sessions.
func (a *Auth) Revoke(ctx context.Context, userID int64, hash []byte) error {
	_, err := a.DB.W.ExecContext(ctx, "DELETE FROM sessions WHERE user_id=? AND hash=?", userID, hash)
	return err
}

// Cleanup removes expired sessions, sign-in flows and invitations.
func (a *Auth) Cleanup(ctx context.Context) error {
	now := a.now()
	return a.DB.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.Exec("DELETE FROM sessions WHERE seen<=? OR created<=?", now.Add(-sessionIdle).Unix(), now.Add(-sessionMax).Unix()); err != nil {
			return err
		}
		if _, err := tx.Exec("DELETE FROM oidc_flows WHERE expires<=?", now.Unix()); err != nil {
			return err
		}
		_, err := tx.Exec("DELETE FROM invitations WHERE expires<=?", now.Unix())
		return err
	})
}

// SetupToken returns a new one-time token for creating the first user, or ""
// when a user already exists.
func (a *Auth) SetupToken(ctx context.Context) (string, error) {
	var users int
	if err := a.DB.R.QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&users); err != nil || users > 0 {
		return "", err
	}
	token, hash := NewToken()
	_, err := a.DB.W.ExecContext(ctx, "INSERT OR REPLACE INTO meta VALUES('setup',?)", hash)
	return token, err
}

// CheckSetup reports whether token may create the first user.
func (a *Auth) CheckSetup(tx interface {
	QueryRow(string, ...any) *sql.Row
}, token string) bool {
	var hash []byte
	err := tx.QueryRow("SELECT v FROM meta WHERE k='setup' AND NOT EXISTS(SELECT 1 FROM users)").Scan(&hash)
	return err == nil && token != "" && subtle.ConstantTimeCompare(hash, HashToken(token)) == 1
}
