package web

import (
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"monitor/internal/monitors"
	"monitor/internal/variables"
)

func (s *Server) variableNames(r *http.Request, ws int64) ([]string, error) {
	rows, err := s.DB.R.QueryContext(r.Context(), "SELECT name FROM variables WHERE workspace_id=? ORDER BY name", ws)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names = append(names, name)
	}
	return names, rows.Err()
}

type variableFormData struct {
	variables.Variable
	Action, Error string
	Locked        bool
	UsedBy        []string
}

func (s *Server) variablesPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	tx, err := s.DB.R.BeginTx(r.Context(), nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	list, err := variables.List(tx, s.Repo.Box, u.Workspace.ID)
	if err != nil {
		return err
	}
	return s.render(w, r, 200, "variables", page{Title: "Variables", Tab: "variables", User: u, D: list})
}

func (s *Server) variableForm(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	return s.variableView(w, r, u, "")
}
func (s *Server) variableView(w http.ResponseWriter, r *http.Request, u ctxUser, msg string) error {
	ws := u.Workspace.ID
	d := variableFormData{Action: sprintf("/w/%d/variables/new", ws), Error: msg}
	title := "Add variable"
	if r.PathValue("id") != "" {
		tx, err := s.DB.R.BeginTx(r.Context(), nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		d.Variable, err = variables.Get(tx, s.Repo.Box, ws, pathID(r, "id"), false)
		if errors.Is(err, sql.ErrNoRows) {
			return monitors.ErrNotFound
		}
		if err != nil {
			return err
		}
		d.Locked = d.Secret
		title = "Edit variable"
		d.Action = sprintf("/w/%d/variables/%d/edit", ws, d.ID)
		uses, err := variables.Uses(tx, d.ID)
		if err != nil {
			return err
		}
		for _, use := range uses {
			table := "monitors"
			if use.Kind == "channel" {
				table = "channels"
			}
			var name string
			if err := tx.QueryRow("SELECT name FROM "+table+" WHERE workspace_id=? AND id=?", ws, use.ID).Scan(&name); err != nil {
				return err
			}
			d.UsedBy = append(d.UsedBy, name+" ("+use.Kind+")")
		}
	}
	status := 200
	if msg != "" {
		status = 422
		d.Name, d.Description, d.Rules = r.PostFormValue("name"), r.PostFormValue("description"), r.PostFormValue("rules")
		d.Secret = d.Secret || r.PostForm.Has("secret")
		d.Value = ""
	}
	return s.render(w, r, status, "variable_form", page{Title: title, Tab: "variables", User: u, D: d})
}
func (s *Server) variableSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	p := r.PostForm
	v := variables.Variable{ID: pathID(r, "id"), Workspace: u.Workspace.ID, Name: strings.TrimSpace(p.Get("name")), Description: strings.TrimSpace(p.Get("description")), Secret: p.Has("secret"), Rules: strings.TrimSpace(strings.ReplaceAll(p.Get("rules"), "\r\n", "\n")), Value: strings.ReplaceAll(p.Get("value"), "\r\n", "\n")}
	var affected []monitors.Monitor
	err := s.DB.Tx(r.Context(), func(tx *sql.Tx) error {
		var old variables.Variable
		if r.PathValue("id") != "" {
			var err error
			old, err = variables.Get(tx, s.Repo.Box, v.Workspace, v.ID, true)
			if errors.Is(err, sql.ErrNoRows) {
				return monitors.ErrNotFound
			}
			if err != nil {
				return err
			}
			if old.Secret {
				v.Secret = true
				if old.Rules != v.Rules && v.Value == "" && len(s.Cfg.RevealHash) > 0 {
					status := s.verifyKey(r, u)
					log.Printf("secret destination verification user=%d workspace=%d item=%d status=%d", u.ID, v.Workspace, v.ID, status)
					if status == 429 {
						return variables.Problem("Too many attempts. Try again in 15 minutes.")
					}
					if status != 200 {
						return variables.Problem("Changing destinations requires the reveal key or a replacement secret.")
					}
					v.Value = old.Value
				}
			}
		}
		if err := variables.Save(tx, s.Repo.Box, &v, old); err != nil {
			return err
		}
		if old.ID == 0 || old.Name == v.Name && old.Value == v.Value && old.Rules == v.Rules && old.Secret == v.Secret {
			return nil
		}
		uses, err := variables.Uses(tx, v.ID)
		if err != nil {
			return err
		}
		for _, use := range uses {
			if use.Kind == "channel" {
				err = s.Channels.Rebind(tx, v.Workspace, use.ID, old.Name, v.Name)
			} else {
				var m monitors.Monitor
				m, err = s.Repo.Rebind(r.Context(), tx, v.Workspace, use.ID, old.Name, v.Name)
				affected = append(affected, m)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
	var problem variables.Problem
	if errors.As(err, &problem) || errors.Is(err, monitors.ErrReenter) || errors.Is(err, monitors.ErrReenterBody) {
		return s.variableView(w, r, u, err.Error()+" Nothing was saved. Re-enter any new value.")
	}
	if err != nil {
		return err
	}
	for _, m := range affected {
		if s.Repo.OnSave != nil {
			s.Repo.OnSave(m)
		}
		s.Engine.Reload(m.ID)
	}
	if len(affected) > 0 {
		s.Enricher.Wake()
	}
	s.flash(w, "Variable saved", true)
	return redirect(w, r, "/w/%d/variables", v.Workspace)
}
func (s *Server) variableDelete(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	id, ws := pathID(r, "id"), u.Workspace.ID
	err := s.DB.Tx(r.Context(), func(tx *sql.Tx) error {
		res, err := tx.Exec("DELETE FROM variables WHERE workspace_id=? AND id=? AND NOT EXISTS(SELECT 1 FROM variable_refs WHERE variable_id=?)", ws, id, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return variables.Problem("Remove all references before deleting this variable.")
		}
		return nil
	})
	var problem variables.Problem
	if errors.As(err, &problem) {
		return s.variableView(w, r, u, problem.Error())
	}
	if err != nil {
		return err
	}
	s.flash(w, "Variable deleted", true)
	return redirect(w, r, "/w/%d/variables", ws)
}

func (s *Server) verifyKey(r *http.Request, u ctxUser) int {
	key := strings.TrimSpace(r.PostFormValue("key"))
	if key == "" || len(s.Cfg.RevealHash) != sha256.Size {
		return http.StatusForbidden
	}
	sum := sha256.Sum256([]byte(key))
	valid := subtle.ConstantTimeCompare(sum[:], s.Cfg.RevealHash) == 1
	if !s.Auth.AllowReveal(u.ID, s.client(r), valid) {
		return http.StatusTooManyRequests
	}
	if !valid {
		return http.StatusForbidden
	}
	return http.StatusOK
}

// Reveal is a single POST. There is no unlocked session or persistent browser token.
func (s *Server) reveal(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if len(s.Cfg.RevealHash) != sha256.Size {
		return monitors.ErrNotFound
	}
	ws := u.Workspace.ID
	kind := r.PostFormValue("kind")
	id, _ := strconv.ParseInt(r.PostFormValue("item"), 10, 64)
	switch kind {
	case "variable", "header", "body", "webhook", "token", "chat":
	default:
		return monitors.ErrNotFound
	}
	outcome := "denied"
	defer func() {
		log.Printf("secret reveal user=%d workspace=%d kind=%s item=%d result=%s", u.ID, ws, kind, id, outcome)
	}()
	status := s.verifyKey(r, u)
	if status == http.StatusTooManyRequests {
		outcome = "limited"
		http.Error(w, "Too many attempts. Try again in 15 minutes.", 429)
		return nil
	}
	if status != http.StatusOK {
		http.Error(w, "Invalid reveal key.", 403)
		return nil
	}
	var value string
	switch kind {
	case "variable":
		tx, err := s.DB.R.BeginTx(r.Context(), nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		v, err := variables.Get(tx, s.Repo.Box, ws, id, true)
		if errors.Is(err, sql.ErrNoRows) {
			return monitors.ErrNotFound
		}
		if err != nil {
			return err
		}
		if v.Secret {
			value = v.Value
		}
	case "header", "body":
		m, err := s.Repo.Get(r.Context(), ws, id, true)
		if err != nil {
			return err
		}
		if kind == "body" {
			value = m.Body
		} else {
			for _, h := range m.Headers {
				if strings.EqualFold(h.Name, r.PostFormValue("header")) {
					value = h.Value
				}
			}
		}
	default:
		c, err := s.Channels.Get(r.Context(), ws, id)
		if err != nil {
			return err
		}
		value = map[string]string{"webhook": c.URL, "token": c.Token, "chat": c.Chat}[kind]
	}
	if value == "" {
		return monitors.ErrNotFound
	}
	outcome = "allowed"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, err := w.Write([]byte(value))
	return err
}
