package auth

import (
	"context"
	"database/sql"
	"errors"
)

type Role int

const (
	None Role = iota
	Viewer
	Editor
	Owner
)

func (r Role) String() string {
	return [...]string{"None", "Viewer", "Editor", "Owner"}[r]
}

func (r Role) Valid() bool { return r >= Viewer && r <= Owner }

func (a *Auth) RoleIn(ctx context.Context, userID, workspaceID int64) (Role, error) {
	var r Role
	err := a.DB.R.QueryRowContext(ctx, "SELECT role FROM memberships WHERE workspace_id=? AND user_id=?", workspaceID, userID).Scan(&r)
	if errors.Is(err, sql.ErrNoRows) {
		return None, nil
	}
	return r, err
}

// SetRole changes a member's role. None removes the member.
func (a *Auth) SetRole(ctx context.Context, workspaceID, userID int64, r Role) error {
	return a.DB.Tx(ctx, func(tx *sql.Tx) error {
		var res sql.Result
		var err error
		if r == None {
			res, err = tx.Exec("DELETE FROM memberships WHERE workspace_id=? AND user_id=?", workspaceID, userID)
		} else {
			res, err = tx.Exec("UPDATE memberships SET role=? WHERE workspace_id=? AND user_id=?", r, workspaceID, userID)
		}
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		var owners int
		if err := tx.QueryRow("SELECT count(*) FROM memberships WHERE workspace_id=? AND role=?", workspaceID, Owner).Scan(&owners); err != nil {
			return err
		}
		if owners == 0 {
			return ErrLastOwner
		}
		return nil
	})
}

type Workspace struct {
	ID   int64
	Name string
	Role Role
}

// Workspaces lists the workspaces a user belongs to.
func (a *Auth) Workspaces(ctx context.Context, userID int64) (out []Workspace, err error) {
	rows, err := a.DB.R.QueryContext(ctx, "SELECT w.id,w.name,m.role FROM memberships m JOIN workspaces w ON w.id=m.workspace_id WHERE m.user_id=? ORDER BY w.name COLLATE NOCASE,w.id", userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var w Workspace
		if err := rows.Scan(&w.ID, &w.Name, &w.Role); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

type Member struct {
	User   User
	Role   Role
	SSO    bool
	Active int64 // last seen, 0 when there is no session
}

func (a *Auth) Members(ctx context.Context, workspaceID int64) (out []Member, err error) {
	rows, err := a.DB.R.QueryContext(ctx, `SELECT u.id,u.name,coalesce(u.login,''),coalesce(u.email,''),m.role,
		EXISTS(SELECT 1 FROM identities i WHERE i.user_id=u.id), coalesce((SELECT max(seen) FROM sessions s WHERE s.user_id=u.id),0)
		FROM memberships m JOIN users u ON u.id=m.user_id WHERE m.workspace_id=? ORDER BY m.role DESC,u.name COLLATE NOCASE`, workspaceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.User.ID, &m.User.Name, &m.User.Login, &m.User.Email, &m.Role, &m.SSO, &m.Active); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// CreateWorkspace adds a workspace owned by userID.
func (a *Auth) CreateWorkspace(tx *sql.Tx, name string, userID int64) (int64, error) {
	r, err := tx.Exec("INSERT INTO workspaces(name,created) VALUES(?,?)", name, a.now().Unix())
	if err != nil {
		return 0, err
	}
	id, _ := r.LastInsertId()
	_, err = tx.Exec("INSERT INTO memberships VALUES(?,?,?)", id, userID, Owner)
	return id, err
}
