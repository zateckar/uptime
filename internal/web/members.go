package web

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"

	"monitor/internal/auth"
	"monitor/internal/monitors"
)

var sscanf = fmt.Sscanf

type memberView struct {
	ID                             int64
	Name, Login, SignIn, Last, Now string
	Roles                          []option
	Self                           bool
}

type inviteView struct{ Hash, Role, Email, Expires string }

type membersData struct {
	WS                int64
	List              []memberView
	Invites           []inviteView
	Roles             []option
	SSO               bool
	Link, Err, WSName string
	WSErr             string
}

func roleOptions(current auth.Role) (out []option) {
	for _, r := range []auth.Role{auth.Viewer, auth.Editor, auth.Owner} {
		out = append(out, option{strconv.Itoa(int(r)), r.String(), r == current})
	}
	return
}

func (s *Server) membersPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	return s.membersView(w, r, u, http.StatusOK, membersData{})
}

func (s *Server) membersView(w http.ResponseWriter, r *http.Request, u ctxUser, status int, d membersData) error {
	c := s.clock(u)
	d.WS, d.Roles, d.SSO = u.Workspace.ID, roleOptions(auth.Viewer), s.OIDC != nil || s.Cfg.ProxyAuth
	if d.WSName == "" {
		d.WSName = u.Workspace.Name
	}
	list, err := s.Auth.Members(r.Context(), d.WS)
	if err != nil {
		return err
	}
	for _, m := range list {
		v := memberView{ID: m.User.ID, Name: m.User.Name, Login: m.User.Login, SignIn: "Password", Last: "Not signed in", Roles: roleOptions(m.Role), Self: m.User.ID == u.ID}
		if m.SSO {
			v.SignIn, v.Login = "Single sign-on", m.User.Email
		}
		if m.Active > 0 {
			v.Last = c.when(m.Active)
		}
		d.List = append(d.List, v)
	}
	inv, err := s.Auth.Invitations(r.Context(), d.WS)
	if err != nil {
		return err
	}
	for _, i := range inv {
		v := inviteView{hex.EncodeToString(i.Hash), i.Role.String(), i.Email, c.when(i.Expires)}
		if v.Email == "" {
			v.Email = "Anyone with the link"
		}
		d.Invites = append(d.Invites, v)
	}
	return s.render(w, r, status, "members", page{Title: "Members", User: u, Tab: "members", D: d})
}

func (s *Server) inviteCreate(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	role, _ := strconv.Atoi(r.PostFormValue("role"))
	email := ""
	if s.OIDC != nil || s.Cfg.ProxyAuth {
		email = r.PostFormValue("email")
	}
	token, err := s.Auth.Invite(r.Context(), u.Workspace.ID, auth.Role(role), email)
	if err != nil {
		if userError(err) {
			return s.membersView(w, r, u, http.StatusUnprocessableEntity, membersData{Err: err.Error()})
		}
		return err
	}
	return s.membersView(w, r, u, http.StatusOK, membersData{Link: s.Cfg.URL.String() + "/invite/" + token})
}

func (s *Server) inviteRevoke(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	h, err := hex.DecodeString(r.PostFormValue("invitation"))
	if err != nil {
		return monitors.ErrNotFound
	}
	if err := s.Auth.RevokeInvite(r.Context(), u.Workspace.ID, h); err != nil {
		return err
	}
	s.flash(w, "Invitation withdrawn", true)
	return redirect(w, r, "/w/%d/members", u.Workspace.ID)
}

func (s *Server) memberRole(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	n, err := strconv.Atoi(r.PostFormValue("role"))
	role, user := auth.Role(n), pathID(r, "user")
	if err != nil || role != auth.None && !role.Valid() {
		return monitors.ErrNotFound
	}
	switch err := s.Auth.SetRole(r.Context(), u.Workspace.ID, user, role); {
	case errors.Is(err, sql.ErrNoRows):
		return monitors.ErrNotFound
	case errors.Is(err, auth.ErrLastOwner):
		s.flash(w, err.Error(), false)
	case err != nil:
		return err
	case role == auth.None:
		s.flash(w, "Member removed", true)
	default:
		s.flash(w, "Role changed to "+role.String(), true)
	}
	if now, err := s.Auth.RoleIn(r.Context(), u.ID, u.Workspace.ID); err != nil || now < auth.Owner { // changed their own role
		return redirect(w, r, "/")
	}
	return redirect(w, r, "/w/%d/members", u.Workspace.ID)
}

func (s *Server) workspaceRename(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	name, err := workspaceName(r.PostFormValue("name"))
	if err != nil {
		return s.membersView(w, r, u, http.StatusUnprocessableEntity, membersData{WSErr: err.Error()})
	}
	if _, err := s.DB.W.ExecContext(r.Context(), "UPDATE workspaces SET name=? WHERE id=?", name, u.Workspace.ID); err != nil {
		return err
	}
	s.flash(w, "Workspace renamed", true)
	return redirect(w, r, "/w/%d/members", u.Workspace.ID)
}

/* Invitation page */

type inviteData struct {
	auth.Invitation
	Token, RoleText, Err    string
	Other                   bool   // made for someone other than the signed-in user
	Already                 string // the role the signed-in user has, if the invitation adds nothing
	Fields                  []field
	SSO, SSOLink, LoginLink string
}

var roleText = map[auth.Role]string{auth.Viewer: "a viewer", auth.Editor: "an editor", auth.Owner: "an owner"}

// already returns the user's role if the invitation would add nothing to it.
func (u ctxUser) already(i auth.Invitation) string {
	for _, ws := range u.Workspaces {
		if ws.ID == i.Workspace && ws.Role >= i.Role {
			return roleText[ws.Role]
		}
	}
	return ""
}

func (s *Server) invitePage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	return s.inviteView(w, r, u, http.StatusOK, "")
}

func (s *Server) inviteView(w http.ResponseWriter, r *http.Request, u ctxUser, status int, msg string) error {
	w.Header().Set("Referrer-Policy", "no-referrer")
	token := r.PathValue("token")
	i, err := s.Auth.PeekInvite(r.Context(), token)
	if errors.Is(err, auth.ErrInvite) {
		s.message(w, r, u, http.StatusNotFound, "Invitation not valid", err.Error())
		return nil
	}
	if err != nil {
		return err
	}
	d := inviteData{Invitation: i, Token: token, RoleText: roleText[i.Role], Already: u.already(i), Err: msg, LoginLink: "/login?next=/invite/" + token}
	d.Other = i.Email != "" && !strings.EqualFold(i.Email, u.Email)
	if i.Email == "" { // a new local account cannot prove an address
		d.Fields = accountFields(r)
	}
	if s.OIDC != nil {
		d.SSO, d.SSOLink = s.Cfg.OIDC.Name, "/oidc/start?invite="+token
	}
	return s.render(w, r, status, "invite", page{Title: "Join " + i.WorkspaceName, User: u, Window: true, D: d})
}

func (s *Server) inviteAccept(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	token, user, fresh := r.PathValue("token"), u.ID, u.ID == 0
	i, err := s.Auth.PeekInvite(r.Context(), token)
	if err != nil {
		return s.inviteView(w, r, u, http.StatusUnprocessableEntity, err.Error()) // before any password is hashed
	}
	if u.already(i) != "" { // keep the link for the person it is meant for
		return s.inviteView(w, r, u, http.StatusUnprocessableEntity, "")
	}
	var ws int64
	var h auth.Hash
	if fresh {
		if h, err = s.Auth.HashPassword(r.PostFormValue("password")); err != nil {
			return s.inviteView(w, r, u, http.StatusUnprocessableEntity, err.Error())
		}
	}
	err = s.DB.Tx(r.Context(), func(tx *sql.Tx) (err error) {
		if fresh {
			if user, err = s.Auth.CreateLocal(tx, r.PostFormValue("name"), r.PostFormValue("login"), h, false); err != nil {
				return err
			}
		}
		ws, err = s.Auth.AcceptInvite(tx, token, user, u.Email)
		return err
	})
	if err != nil {
		if errors.Is(err, auth.ErrInvite) || userError(err) {
			return s.inviteView(w, r, u, http.StatusUnprocessableEntity, err.Error())
		}
		return err
	}
	if fresh {
		if err := s.signIn(w, r, user); err != nil {
			return err
		}
	}
	s.flash(w, "You joined the workspace", true)
	return redirect(w, r, "/w/%d/monitors", ws)
}

/* Single sign-on */

func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if s.OIDC == nil {
		return monitors.ErrNotFound
	}
	address, state, err := s.Auth.StartOIDC(r.Context(), s.OIDC, r.FormValue("invite"))
	if err != nil {
		return s.oidcFailed(w, r, u, err)
	}
	s.setCookie(w, "oidc", state, 600)
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, address, http.StatusSeeOther)
	return nil
}

func (s *Server) oidcFailed(w http.ResponseWriter, r *http.Request, u ctxUser, err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	text := "The sign-in provider's answer could not be accepted. The app's log has the details."
	if userError(err) {
		text = err.Error()
	} else {
		log.Printf("single sign-on failed: %v", err)
	}
	return s.render(w, r, http.StatusBadRequest, "message", page{Title: "Sign-in failed", User: u, Window: true, D: messageData{text, "/login", "Start again"}})
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if s.OIDC == nil {
		return monitors.ErrNotFound
	}
	cookie := ""
	if c, err := r.Cookie(s.cookieName("oidc")); err == nil {
		cookie = c.Value
	}
	s.setCookie(w, "oidc", "", -1)
	user, ws, inviteErr, err := s.Auth.FinishOIDC(r.Context(), s.OIDC, r.FormValue("state"), cookie, r.FormValue("code"))
	if err != nil {
		if e := r.FormValue("error"); e != "" {
			log.Printf("the sign-in provider refused a sign-in: %.100q", e)
		}
		return s.oidcFailed(w, r, u, err)
	}
	if err := s.signIn(w, r, user); err != nil {
		return err
	}
	if inviteErr != nil {
		s.flash(w, inviteErr.Error(), false)
	} else if ws != 0 {
		s.flash(w, "You joined the workspace", true)
		return redirect(w, r, "/w/%d/monitors", ws)
	}
	return redirect(w, r, "/")
}
