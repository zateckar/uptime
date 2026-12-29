package web

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"monitor/internal/auth"
	"monitor/internal/monitors"
)

// safeNext accepts only paths of this app.
func safeNext(s string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, `/\`) || strings.ContainsAny(s, "\\\r\n\t") {
		return "/"
	}
	return s
}

func (s *Server) signIn(w http.ResponseWriter, r *http.Request, user int64) error {
	token, err := s.Auth.StartSession(r.Context(), user, r.UserAgent())
	if err != nil {
		return err
	}
	log.Printf("user %d signed in from %s", user, s.clientIP(r))
	s.setCookie(w, "session", token, 7*86400)
	return nil
}

type loginData struct {
	Next, Login, Err, SSO, SSOLink string
	Setup                          bool
}

func (s *Server) loginView(w http.ResponseWriter, r *http.Request, status int, msg string) error {
	d := loginData{Next: safeNext(r.FormValue("next")), Login: r.PostFormValue("login"), Err: msg}
	if s.OIDC != nil {
		d.SSO, d.SSOLink = s.Cfg.OIDC.Name, "/oidc/start"
	}
	if err := s.DB.R.QueryRowContext(r.Context(), "SELECT NOT EXISTS(SELECT 1 FROM users)").Scan(&d.Setup); err != nil {
		return err
	}
	return s.render(w, r, status, "login", page{Title: "Sign in", Window: true, D: d})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if u.ID != 0 {
		return redirect(w, r, "%s", safeNext(r.FormValue("next")))
	}
	return s.loginView(w, r, http.StatusOK, "")
}

func (s *Server) login(w http.ResponseWriter, r *http.Request, _ ctxUser) error {
	u, err := s.Auth.Login(r.Context(), r.PostFormValue("login"), r.PostFormValue("password"), s.client(r), s.cookie(r, "device"))
	if err != nil {
		log.Printf("sign-in from %s refused: %v", s.clientIP(r), err) // no names: people type passwords there by mistake
	}
	switch {
	case errors.Is(err, auth.ErrBadLogin):
		return s.loginView(w, r, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, auth.ErrThrottled):
		return s.loginView(w, r, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, auth.ErrBusy):
		return s.loginView(w, r, http.StatusServiceUnavailable, err.Error())
	case err != nil:
		return err
	}
	if err := s.signIn(w, r, u.ID); err != nil {
		return err
	}
	s.setCookie(w, "device", s.Auth.Device(u.Login), 365*86400)
	return redirect(w, r, "%s", safeNext(r.PostFormValue("next")))
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if err := s.Auth.Revoke(r.Context(), u.ID, u.Session); err != nil {
		return err
	}
	s.setCookie(w, "session", "", -1)
	return redirect(w, r, "/login")
}

type formData struct {
	Fields             []field
	Err, Action, Token string
}

// accountFields are shared by the setup and invitation pages.
func accountFields(r *http.Request) []field {
	return []field{
		{Name: "name", Label: "Your name", Value: r.PostFormValue("name"), Auto: "name"},
		{Name: "login", Label: "User name", Value: r.PostFormValue("login"), Auto: "username"},
		{Name: "password", Label: "Password", Type: "password", Auto: "new-password", Hint: "At least 12 characters."},
	}
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	return s.setupView(w, r, http.StatusOK, "")
}

func (s *Server) setupView(w http.ResponseWriter, r *http.Request, status int, msg string) error {
	token := r.FormValue("token")
	if !s.Auth.CheckSetup(s.DB.R, token) {
		return monitors.ErrNotFound
	}
	d := formData{Fields: append(accountFields(r), field{Name: "workspace", Label: "First workspace", Value: r.PostFormValue("workspace"), Hint: "For example the name of your team."}), Err: msg, Token: token}
	return s.render(w, r, status, "setup", page{Title: "Create the first account", Window: true, D: d})
}

// userError tells messages for people from technical errors.
func userError(err error) bool {
	m := err.Error()
	return strings.HasSuffix(m, ".") && m[0] >= 'A' && m[0] <= 'Z'
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request, _ ctxUser) error {
	if !s.Auth.CheckSetup(s.DB.R, r.PostFormValue("token")) {
		return monitors.ErrNotFound
	}
	var id int64
	h, err := s.Auth.HashPassword(r.PostFormValue("password"))
	if err != nil {
		return s.setupView(w, r, http.StatusUnprocessableEntity, err.Error())
	}
	err = s.DB.Tx(r.Context(), func(tx *sql.Tx) (err error) {
		if !s.Auth.CheckSetup(tx, r.PostFormValue("token")) {
			return monitors.ErrNotFound
		}
		name, err := workspaceName(r.PostFormValue("workspace"))
		if err != nil {
			return err
		}
		if id, err = s.Auth.CreateLocal(tx, r.PostFormValue("name"), r.PostFormValue("login"), h, true); err != nil {
			return err
		}
		if _, err = s.Auth.CreateWorkspace(tx, name, id); err != nil {
			return err
		}
		_, err = tx.Exec("DELETE FROM meta WHERE k='setup'")
		return err
	})
	if err != nil {
		if userError(err) {
			return s.setupView(w, r, http.StatusUnprocessableEntity, err.Error())
		}
		return err
	}
	if err := s.signIn(w, r, id); err != nil {
		return err
	}
	return redirect(w, r, "/")
}

func workspaceName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 60 {
		return "", errors.New("Enter a workspace name of up to 60 characters.")
	}
	return s, nil
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if len(u.Workspaces) > 0 {
		if text, ok := s.takeFlash(w, r); text != "" {
			s.flash(w, text, ok) // keep it for the next page
		}
		return redirect(w, r, "/w/%d/monitors", u.Workspaces[0].ID)
	}
	d := messageData{"Ask an owner for an invitation. The link they send you gives you access to their workspace.", "/account", "Your account"}
	if u.Admin {
		d = messageData{"Create a workspace to start monitoring.", "/admin/workspaces", "Manage workspaces"}
	}
	return s.render(w, r, http.StatusOK, "message", page{Title: "You are not in a workspace yet", User: u, Window: true, D: d})
}

func (s *Server) switchWorkspace(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	for _, ws := range u.Workspaces {
		if sprintf("%d", ws.ID) == r.FormValue("ws") {
			return redirect(w, r, "/w/%d/monitors", ws.ID)
		}
	}
	return monitors.ErrNotFound
}

type sessionRow struct {
	Hash, Agent, Created, Seen string
	Current                    bool
}

type accountData struct {
	Zone     field
	Password []field
	PwErr    string
	Sessions []sessionRow
	Zones    []string
}

// zones are suggestions; any name from the IANA database is accepted.
var zones = strings.Fields(`UTC Africa/Cairo Africa/Johannesburg Africa/Lagos America/Bogota America/Chicago America/Denver America/Los_Angeles
	America/Mexico_City America/New_York America/Sao_Paulo America/Toronto Asia/Dubai Asia/Hong_Kong Asia/Jerusalem Asia/Kolkata Asia/Seoul
	Asia/Shanghai Asia/Singapore Asia/Tokyo Australia/Melbourne Australia/Sydney Europe/Amsterdam Europe/Athens Europe/Berlin Europe/Bratislava
	Europe/Budapest Europe/Dublin Europe/Helsinki Europe/Istanbul Europe/Kyiv Europe/Lisbon Europe/London Europe/Madrid Europe/Paris Europe/Prague
	Europe/Rome Europe/Stockholm Europe/Vienna Europe/Warsaw Europe/Zurich Pacific/Auckland`)

// Global pages keep the originating tab's navigation. Only memberships
// loaded for this request may supply the workspace and role. This is
// independent of authorization for workspace routes.
func navigationUser(r *http.Request, u ctxUser) ctxUser {
	if len(u.Workspaces) > 0 {
		u.Workspace = u.Workspaces[0]
		id := r.URL.Query().Get("ws")
		for _, ws := range u.Workspaces {
			if sprintf("%d", ws.ID) == id {
				u.Workspace = ws
				break
			}
		}
	}
	return u
}

func globalRedirect(w http.ResponseWriter, r *http.Request, u ctxUser, path string) error {
	if ws := navigationUser(r, u).Workspace.ID; ws != 0 {
		return redirect(w, r, "%s?ws=%d", path, ws)
	}
	return redirect(w, r, "%s", path)
}

func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	return s.accountView(w, r, u, http.StatusOK, "", "")
}

func (s *Server) accountView(w http.ResponseWriter, r *http.Request, u ctxUser, status int, zoneErr, pwErr string) error {
	c := s.clock(u)
	d := accountData{Zones: zones, PwErr: pwErr, Zone: field{Name: "tz", Label: "Time zone", Value: u.TZ, Hint: "Used for all times you see, such as Europe/Prague.", Err: zoneErr}}
	if u.HasPasswd {
		d.Password = []field{
			{Name: "old", Label: "Current password", Type: "password", Auto: "current-password"},
			{Name: "new", Label: "New password", Type: "password", Auto: "new-password", Hint: "At least 12 characters. Your other sessions will be signed out."},
		}
	}
	list, err := s.Auth.Sessions(r.Context(), u.ID)
	if err != nil {
		return err
	}
	for _, x := range list {
		h := hex.EncodeToString(x.Hash)
		d.Sessions = append(d.Sessions, sessionRow{h, agentName(x.Agent), c.when(x.Created), c.when(x.Seen), h == hex.EncodeToString(u.Session)})
	}
	return s.render(w, r, status, "account", page{Title: "Account", User: navigationUser(r, u), Tab: "account", D: d})
}

// agentName shortens a User-Agent to browser and system.
func agentName(a string) string {
	pick := func(def string, pairs ...string) string {
		for i := 0; i < len(pairs); i += 2 {
			if strings.Contains(a, pairs[i]) {
				return pairs[i+1]
			}
		}
		return def
	}
	b := pick("Browser", "Edg/", "Edge", "OPR/", "Opera", "Firefox/", "Firefox", "Chrome/", "Chrome", "Safari/", "Safari")
	return b + " on " + pick("unknown system", "Windows", "Windows", "Android", "Android", "iPhone", "iPhone", "iPad", "iPad", "Mac OS", "macOS", "Linux", "Linux")
}

func (s *Server) accountSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if r.PostFormValue("form") == "zone" {
		tz := strings.TrimSpace(r.PostFormValue("tz"))
		if _, err := time.LoadLocation(tz); err != nil || tz == "" || tz == "Local" {
			return s.accountView(w, r, u, http.StatusUnprocessableEntity, "This time zone is not known. Use a name such as Europe/Prague.", "")
		}
		if _, err := s.DB.W.ExecContext(r.Context(), "UPDATE users SET tz=? WHERE id=?", tz, u.ID); err != nil {
			return err
		}
		s.flash(w, "Time zone saved", true)
		return globalRedirect(w, r, u, "/account")
	}
	err := s.Auth.SetPassword(r.Context(), u.ID, r.PostFormValue("old"), r.PostFormValue("new"), u.Session)
	if err != nil {
		if userError(err) {
			return s.accountView(w, r, u, http.StatusUnprocessableEntity, "", err.Error())
		}
		return err
	}
	log.Printf("user %d changed their password from %s", u.ID, s.clientIP(r))
	s.flash(w, "Password changed. Your other sessions were signed out.", true)
	return globalRedirect(w, r, u, "/account")
}

func (s *Server) sessionRevoke(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	h, err := hex.DecodeString(r.PostFormValue("session"))
	if err != nil {
		return monitors.ErrNotFound
	}
	if err := s.Auth.Revoke(r.Context(), u.ID, h); err != nil {
		return err
	}
	s.flash(w, "Session signed out", true)
	return globalRedirect(w, r, u, "/account")
}

/* Workspaces, for the administrator */

type workspaceRow struct {
	ID                       int64
	Name                     string
	Members, Monitors, Alert int
	Member                   bool
}

type workspacesData struct {
	List []workspaceRow
	New  field
	Err  string
}

func (s *Server) workspacesPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	return s.workspacesView(w, r, u, http.StatusOK, "", "")
}

func (s *Server) workspacesView(w http.ResponseWriter, r *http.Request, u ctxUser, status int, newErr, delErr string) error {
	d := workspacesData{Err: delErr, New: field{Name: "name", Label: "Name", Value: r.PostFormValue("name"), Err: newErr, Hint: "You become its first owner."}}
	rows, err := s.DB.R.QueryContext(r.Context(), `SELECT id,name,(SELECT count(*) FROM memberships WHERE workspace_id=w.id),
		(SELECT count(*) FROM monitors WHERE workspace_id=w.id AND deleted IS NULL) FROM workspaces w ORDER BY name COLLATE NOCASE,id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	mine := make(map[int64]bool, len(u.Workspaces))
	for _, ws := range u.Workspaces {
		mine[ws.ID] = true
	}
	for rows.Next() {
		var x workspaceRow
		if err := rows.Scan(&x.ID, &x.Name, &x.Members, &x.Monitors); err != nil {
			return err
		}
		x.Member = mine[x.ID]
		d.List = append(d.List, x)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return s.render(w, r, status, "workspaces", page{Title: "Workspaces", User: navigationUser(r, u), Tab: "admin", D: d})
}

func (s *Server) workspaceCreate(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	name, err := workspaceName(r.PostFormValue("name"))
	if err != nil {
		return s.workspacesView(w, r, u, http.StatusUnprocessableEntity, err.Error(), "")
	}
	var id int64
	if err := s.DB.Tx(r.Context(), func(tx *sql.Tx) (err error) { id, err = s.Auth.CreateWorkspace(tx, name, u.ID); return }); err != nil {
		return err
	}
	s.flash(w, "Workspace created", true)
	return redirect(w, r, "/w/%d/monitors", id)
}

func (s *Server) workspaceDelete(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	id := pathID(r, "id")
	var name string
	if err := s.DB.R.QueryRowContext(r.Context(), "SELECT name FROM workspaces WHERE id=?", id).Scan(&name); err != nil {
		return monitors.ErrNotFound
	}
	if strings.TrimSpace(r.PostFormValue("confirm")) != strings.TrimSpace(name) {
		return s.workspacesView(w, r, u, http.StatusUnprocessableEntity, "", "“"+name+"” was not deleted, because the name you typed is different.")
	}
	list, err := s.Repo.List(r.Context(), id, 0)
	if err != nil {
		return err
	}
	if _, err := s.DB.W.ExecContext(r.Context(), "DELETE FROM workspaces WHERE id=?", id); err != nil {
		return err
	}
	for _, m := range list {
		s.Engine.Reload(m.ID)
	}
	log.Printf("workspace %d was deleted by user %d", id, u.ID)
	s.flash(w, "Workspace deleted", true)
	return globalRedirect(w, r, u, "/admin/workspaces")
}
