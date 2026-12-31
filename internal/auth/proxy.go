package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// ProxyUser uses a separate issuer that cannot collide with an HTTPS OIDC
// issuer. Only the proxy's stable subject identifies an account.
func (a *Auth) ProxyUser(ctx context.Context, subject, email, preferred string) (User, error) {
	name := firstOf(preferred, subject)
	if len(name) > 100 {
		name = strings.ToValidUTF8(name[:100], "")
	}
	const lookup = "SELECT user_id FROM identities WHERE issuer='proxy' AND subject=?"
	var id int64
	err := a.DB.R.QueryRowContext(ctx, lookup, subject).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		err = a.DB.Tx(ctx, func(tx *sql.Tx) error {
			// A concurrent request may have provisioned this user already.
			if err := tx.QueryRow(lookup, subject).Scan(&id); !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			// Keep the first account reserved for the setup link.
			err := tx.QueryRow(`INSERT INTO users(name,email,created)
				SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM users) RETURNING id`,
				name, email, a.now().Unix()).Scan(&id)
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNoSetup
			}
			if err != nil {
				return err
			}
			_, err = tx.Exec("INSERT INTO identities(issuer,subject,user_id) VALUES('proxy',?,?)", subject, id)
			return err
		})
	}
	if err != nil {
		return User{}, err
	}
	u, err := a.User(ctx, id)
	if err == nil && (u.Name != name || u.Email != email) {
		_, err = a.DB.W.ExecContext(ctx, "UPDATE users SET name=?,email=? WHERE id=?", name, email, id)
		u.Name, u.Email = name, email
	}
	return u, err
}
