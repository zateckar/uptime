package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

const inviteLife = 72 * time.Hour

var ErrInvite = errors.New("This invitation is not valid. It may have been used, expired, or been made for another address. Ask an owner for a new one.")

type Invitation struct {
	Hash          []byte
	Workspace     int64
	WorkspaceName string
	Role          Role
	Email         string // when set, only this verified address may accept
	Expires       int64
}

// Invite creates a single-use invitation. The token cannot be shown again.
func (a *Auth) Invite(ctx context.Context, workspace int64, r Role, email string) (string, error) {
	email = strings.TrimSpace(email)
	if !r.Valid() {
		return "", errors.New("Choose a role.")
	}
	if email != "" && (!strings.Contains(email, "@") || len(email) > 254) {
		return "", errors.New("Enter a full email address, or leave the field empty.")
	}
	token, hash := NewToken()
	_, err := a.DB.W.ExecContext(ctx, "INSERT INTO invitations VALUES(?,?,?,?,?)", hash, workspace, r, email, a.now().Add(inviteLife).Unix())
	return token, err
}

const inviteSQL = "SELECT i.hash,i.workspace_id,w.name,i.role,i.email,i.expires FROM invitations i JOIN workspaces w ON w.id=i.workspace_id WHERE i.expires>? AND "

func scanInvite(r interface{ Scan(...any) error }) (i Invitation, err error) {
	err = r.Scan(&i.Hash, &i.Workspace, &i.WorkspaceName, &i.Role, &i.Email, &i.Expires)
	return
}

// PeekInvite describes an invitation without using it.
func (a *Auth) PeekInvite(ctx context.Context, token string) (Invitation, error) {
	i, err := scanInvite(a.DB.R.QueryRowContext(ctx, inviteSQL+"i.hash=?", a.now().Unix(), HashToken(token)))
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrInvite
	}
	return i, err
}

// Invitations lists open invitations of a workspace.
func (a *Auth) Invitations(ctx context.Context, workspace int64) (out []Invitation, err error) {
	rows, err := a.DB.R.QueryContext(ctx, inviteSQL+"i.workspace_id=? ORDER BY i.expires", a.now().Unix(), workspace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		i, err := scanInvite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (a *Auth) RevokeInvite(ctx context.Context, workspace int64, hash []byte) error {
	_, err := a.DB.W.ExecContext(ctx, "DELETE FROM invitations WHERE workspace_id=? AND hash=?", workspace, hash)
	return err
}

// AcceptInvite uses up an invitation and adds the user to its workspace. It
// changes nothing when it returns ErrInvite.
func (a *Auth) AcceptInvite(tx *sql.Tx, token string, userID int64, verifiedEmail string) (workspace int64, err error) {
	var r Role
	err = tx.QueryRow("DELETE FROM invitations WHERE hash=? AND expires>? AND (email='' OR email=? COLLATE NOCASE) RETURNING workspace_id,role",
		HashToken(token), a.now().Unix(), verifiedEmail).Scan(&workspace, &r)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrInvite
	}
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec("INSERT INTO memberships VALUES(?,?,?) ON CONFLICT DO UPDATE SET role=max(role,excluded.role)", workspace, userID, r)
	return workspace, err
}
