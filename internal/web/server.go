// Package web serves the user interface as complete HTML pages.
package web

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"monitor/internal/alert"
	"monitor/internal/auth"
	"monitor/internal/config"
	"monitor/internal/engine"
	"monitor/internal/enrich"
	"monitor/internal/monitors"
	"monitor/internal/probe"
	"monitor/internal/store"
)

type Server struct {
	DNSCache *probe.DNSCache
	Cfg      config.Config
	DB       *store.DB
	Auth     *auth.Auth
	Repo     *monitors.Repo
	Engine   *engine.Engine
	Channels *alert.Channels
	Outbox   *alert.Outbox
	Enricher *enrich.Enricher
	OIDC     *auth.Provider // nil when single sign-on is off
	Now      func() time.Time
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ctxUser is the signed-in user together with the current workspace.
type ctxUser struct {
	auth.User
	Session    []byte
	Workspace  auth.Workspace
	Workspaces []auth.Workspace
	started    time.Time
}

func (u ctxUser) Can(r int) bool { return u.Workspace.Role >= auth.Role(r) }

// Who names the user and their role in the current workspace.
func (u ctxUser) Who() string {
	if u.Workspace.ID == 0 {
		return u.Name
	}
	return u.Name + ", " + strings.ToLower(u.Workspace.Role.String())
}

type handler func(w http.ResponseWriter, r *http.Request, u ctxUser) error

// workspaceRoutes lists every page below /w/{ws} and the role it needs.
func (s *Server) workspaceRoutes() []route {
	const v, e, o = auth.Viewer, auth.Editor, auth.Owner
	return []route{
		{"GET /w/{ws}/monitors", v, s.monitorPage},
		{"GET /w/{ws}/monitors/{id}", v, s.monitorPage},
		{"GET /w/{ws}/monitors/new", e, s.monitorForm},
		{"POST /w/{ws}/monitors/new", e, s.monitorSave},
		{"GET /w/{ws}/monitors/{id}/edit", e, s.monitorForm},
		{"POST /w/{ws}/monitors/{id}/edit", e, s.monitorSave},
		{"POST /w/{ws}/monitors/{id}/delete", e, s.monitorDelete},
		{"POST /w/{ws}/monitors/{id}/check", e, s.monitorCheck},
		{"POST /w/{ws}/monitors/{id}/refresh", e, s.monitorRefresh},
		{"POST /w/{ws}/monitors/{id}/pause", e, s.monitorPause},
		{"POST /w/{ws}/monitors/{id}/resume", e, s.monitorPause},
		{"GET /w/{ws}/incidents", v, s.incidentsPage},
		{"GET /w/{ws}/variables", e, s.variablesPage},
		{"GET /w/{ws}/variables/new", o, s.variableForm},
		{"POST /w/{ws}/variables/new", o, s.variableSave},
		{"GET /w/{ws}/variables/{id}/edit", o, s.variableForm},
		{"POST /w/{ws}/variables/{id}/edit", o, s.variableSave},
		{"POST /w/{ws}/variables/{id}/delete", o, s.variableDelete},
		{"POST /w/{ws}/reveal", o, s.reveal},
		{"GET /w/{ws}/channels", v, s.channelsPage},
		{"GET /w/{ws}/channels/new", e, s.channelForm},
		{"POST /w/{ws}/channels/new", e, s.channelSave},
		{"GET /w/{ws}/channels/{id}/edit", e, s.channelForm},
		{"POST /w/{ws}/channels/{id}/edit", e, s.channelSave},
		{"POST /w/{ws}/channels/{id}/test", e, s.channelTest},
		{"POST /w/{ws}/channels/{id}/delete", e, s.channelDelete},
		{"GET /w/{ws}/members", o, s.membersPage},
		{"POST /w/{ws}/members", o, s.inviteCreate},
		{"POST /w/{ws}/members/{user}/role", o, s.memberRole},
		{"POST /w/{ws}/invitations/revoke", o, s.inviteRevoke},
		{"POST /w/{ws}/rename", o, s.workspaceRename},
	}
}

type route struct {
	pattern string
	role    auth.Role
	h       handler
}

const csp = "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if !local(r) {
			http.NotFound(w, r)
			return
		}
		if err := s.DB.R.PingContext(r.Context()); err != nil {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /static/{file}", static)
	for p, h := range map[string]handler{
		"GET /login": s.loginPage, "POST /login": s.login, "GET /setup": s.setupPage, "POST /setup": s.anonymous(s.setup),
		"GET /invite/{token}": s.invitePage, "POST /invite/{token}": s.anonymous(s.inviteAccept),
		"GET /oidc/start": s.anonymous(s.oidcStart), "GET /oidc/callback": s.anonymous(s.oidcCallback),
	} {
		mux.HandleFunc(p, s.open(h))
	}
	for p, h := range map[string]handler{
		"GET /{$}": s.home, "GET /switch": s.switchWorkspace, "POST /logout": s.logout,
		"GET /account": s.accountPage, "POST /account": s.accountSave, "POST /account/sessions/revoke": s.sessionRevoke,
		"GET /admin/workspaces": s.admin(s.workspacesPage), "POST /admin/workspaces": s.admin(s.workspaceCreate),
		"POST /admin/workspaces/{id}/delete": s.admin(s.workspaceDelete),
	} {
		mux.HandleFunc(p, s.signedIn(h))
	}
	for _, rt := range s.workspaceRoutes() {
		mux.HandleFunc(rt.pattern, s.member(rt.role, rt.h))
	}
	mux.HandleFunc("/", s.open(func(http.ResponseWriter, *http.Request, ctxUser) error { return monitors.ErrNotFound }))

	guard := http.NewCrossOriginProtection()
	guard.AddTrustedOrigin(s.Cfg.URL.Scheme + "://" + s.Cfg.URL.Host)
	inner := guard.Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		secure(h)
		if !s.Cfg.Local() {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if len(r.TransferEncoding) > 0 { // a proxy may see its end elsewhere, so nothing may follow
			h.Set("Connection", "close")
		}
		if !s.rightHost(r) && !(r.URL.Path == "/healthz" && local(r)) {
			http.Error(w, "This address does not belong to the app.", http.StatusMisdirectedRequest)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		inner.ServeHTTP(w, r)
	})
}

// open serves pages that do not need a session. The user is set if there is one.
func (s *Server) open(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := s.user(r)
		if err != nil && !errors.Is(err, auth.ErrNoSession) {
			s.fail(w, r, u, err)
			return
		}
		s.run(w, r, u, h)
	}
}

func (s *Server) run(w http.ResponseWriter, r *http.Request, u ctxUser, h handler) {
	if err := r.ParseForm(); err != nil {
		s.message(w, r, u, http.StatusBadRequest, "The form could not be read", "It may be too large. Go back and try again.")
		return
	}
	if err := h(w, r, u); err != nil {
		s.fail(w, r, u, err)
	}
}

func (s *Server) user(r *http.Request) (u ctxUser, err error) {
	u.started = time.Now()
	if s.Cfg.ProxyAuth {
		u.User, err = s.proxyUser(r)
		if err != nil && !errors.Is(err, auth.ErrNoSetup) {
			return ctxUser{}, err
		}
	}
	if u.ID == 0 {
		c, err := r.Cookie(s.cookieName("session"))
		if err != nil {
			return u, auth.ErrNoSession
		}
		if u.User, u.Session, err = s.Auth.Session(r.Context(), c.Value); err != nil {
			return ctxUser{}, err
		}
	}
	u.Workspaces, err = s.Auth.Workspaces(r.Context(), u.ID)
	return u, err
}

func (s *Server) signedIn(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := s.user(r)
		if errors.Is(err, auth.ErrNoSession) {
			to := "/login"
			if r.Method == "GET" && r.URL.Path != "/" {
				to += "?next=" + url.QueryEscape(r.URL.RequestURI())
			}
			http.Redirect(w, r, to, http.StatusSeeOther)
			return
		}
		if err != nil {
			s.fail(w, r, u, err)
			return
		}
		s.run(w, r, u, h)
	}
}

func (s *Server) admin(h handler) handler {
	return func(w http.ResponseWriter, r *http.Request, u ctxUser) error {
		if !u.Admin {
			return monitors.ErrNotFound
		}
		return h(w, r, u)
	}
}

// member lets members of the workspace through. Others cannot tell whether
// the workspace exists.
func (s *Server) member(min auth.Role, h handler) http.HandlerFunc {
	return s.signedIn(func(w http.ResponseWriter, r *http.Request, u ctxUser) error {
		id := pathID(r, "ws")
		for _, ws := range u.Workspaces {
			if ws.ID == id {
				u.Workspace = ws
			}
		}
		if u.Workspace.ID == 0 {
			return monitors.ErrNotFound
		}
		if u.Workspace.Role < min {
			s.message(w, r, u, http.StatusForbidden, "You cannot do this", "Your role in this workspace is "+strings.ToLower(u.Workspace.Role.String())+". Ask an owner for more access.")
			return nil
		}
		return h(w, r, u)
	})
}

// pathID returns 0 for anything but a positive number, which matches no row.
func pathID(r *http.Request, name string) int64 {
	n, _ := strconv.ParseInt(r.PathValue(name), 10, 64)
	return max(n, 0)
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, u ctxUser, err error) {
	switch {
	case errors.Is(err, errProxyIdentity):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, monitors.ErrNotFound):
		s.message(w, r, u, http.StatusNotFound, "Page not found", "It may have been deleted, or you may not have access to it.")
	case errors.Is(err, context.Canceled):
	default:
		log.Printf("%s: %v", r.Pattern, err) // not the path: it may hold an invitation token or line breaks
		s.message(w, r, u, http.StatusInternalServerError, "Something went wrong", "The app's log has the details. Try again in a moment.")
	}
}

func (s *Server) cookieName(n string) string {
	if s.Cfg.Local() {
		return n
	}
	return "__Host-" + n
}

func (s *Server) setCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(name), Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: !s.Cfg.Local(), SameSite: http.SameSiteLaxMode})
}

func (s *Server) cookie(r *http.Request, name string) string {
	c, err := r.Cookie(s.cookieName(name))
	if err != nil {
		return ""
	}
	return c.Value
}

// flash shows a message on the next page.
func (s *Server) flash(w http.ResponseWriter, text string, ok bool) {
	if !ok {
		text = "!" + text
	}
	s.setCookie(w, "flash", url.QueryEscape(text), 30)
}

func (s *Server) takeFlash(w http.ResponseWriter, r *http.Request) (text string, ok bool) {
	c, err := r.Cookie(s.cookieName("flash"))
	if err != nil || r.Header.Get("Sec-Fetch-Dest") == "empty" { // leave it for the page itself
		return "", false
	}
	s.setCookie(w, "flash", "", -1)
	text, _ = url.QueryUnescape(c.Value)
	text, bad := strings.CutPrefix(text, "!")
	return text, !bad
}

func redirect(w http.ResponseWriter, r *http.Request, format string, ids ...any) error {
	to := sprintf(format, ids...)
	// A dialog displays validation errors in place. On success let the
	// browser navigate once, without fetch first following the same URL.
	if r.Method == "POST" && r.Header.Get("X-Dialog") == "1" && strings.HasPrefix(to, "/w/") {
		w.Header().Set("Location", to)
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
	return nil
}
