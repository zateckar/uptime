package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"monitor/internal/alert"
	"monitor/internal/monitors"
)

type headerRow struct {
	Name   string
	Stored bool
}

type channelBox struct {
	alert.Channel
	Checked bool
}

type monitorFormData struct {
	WS, ID                      int64
	Name                        string
	Rows                        [][]field
	Headers                     []headerRow
	HeadersErr                  string
	Channels                    []channelBox
	Action, Back, Submit, Error string
}

func (s *Server) monitorForm(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	m := monitors.Defaults()
	m.Workspace = u.Workspace.ID
	if r.PathValue("id") != "" {
		var err error
		if m, err = s.Repo.Get(r.Context(), u.Workspace.ID, pathID(r, "id"), false); err != nil {
			return err
		}
	}
	v := url.Values{"name": {m.Name}, "url": {m.URL}, "method": {m.Method}, "expect": {m.Expect}, "keyword": {m.Keyword}}
	for k, n := range map[string]int{"every": m.Every, "timeout": m.Timeout, "redirects": m.Redirects, "threshold": m.Threshold, "cert_days": m.CertDays} {
		v.Set(k, strconv.Itoa(n))
	}
	var hs []headerRow
	for _, h := range m.Headers {
		hs = append(hs, headerRow{h.Name, true})
	}
	return s.monitorFormView(w, r, u, http.StatusOK, m, v, hs, nil)
}

func (s *Server) monitorFormView(w http.ResponseWriter, r *http.Request, u ctxUser, status int, m monitors.Monitor, v url.Values, hs []headerRow, errs monitors.FieldErrors) error {
	chs, err := s.Channels.List(r.Context(), u.Workspace.ID)
	if err != nil {
		return err
	}
	f := func(name, label, typ, hint string, lo, hi int) field {
		return field{Name: name, Label: label, Type: typ, Value: v.Get(name), Hint: hint, Err: errs[name], Min: lo, Max: hi}
	}
	method := f("method", "Method", "", "", 0, 0)
	for _, x := range monitors.Methods {
		method.Options = append(method.Options, option{x, x, x == v.Get("method")})
	}
	address := f("url", "Address", "url", "", 0, 0)
	address.Placeholder = "https://"
	keyword := f("keyword", "Response contains", "", "", 0, 0)
	keyword.Placeholder, keyword.Optional = "Optional", true
	d := monitorFormData{WS: u.Workspace.ID, ID: m.ID, Name: m.Name, Headers: append(hs, headerRow{}, headerRow{}), HeadersErr: errs["headers"], Rows: [][]field{
		{f("name", "Name", "", "", 0, 0)},
		{address},
		{method, f("every", "Check every", "number", "seconds", 30, 86400), f("timeout", "Timeout", "number", "seconds", 1, 60)},
		{f("expect", "Expected status", "", "such as 200-299,404", 0, 0), keyword, f("threshold", "Open an incident after", "number", "failures in a row", 1, 20)},
		{f("redirects", "Follow redirects", "number", "at most; 0 turns them off", 0, 10), f("cert_days", "Warn before certificate expiry", "number", "days", 1, 90)},
	}}
	for _, c := range chs {
		d.Channels = append(d.Channels, channelBox{c, slices.Contains(m.Channels, c.ID) || m.ID == 0 && r.Method == "GET"})
	}
	title := "Add monitor"
	d.Submit, d.Action, d.Back = "Add monitor", sprintf("/w/%d/monitors/new", d.WS), sprintf("/w/%d/monitors", d.WS)
	if m.ID != 0 {
		title, d.Submit = "Edit monitor", "Save changes"
		d.Action, d.Back = sprintf("/w/%d/monitors/%d/edit", d.WS, m.ID), sprintf("/w/%d/monitors/%d", d.WS, m.ID)
	}
	if len(errs) > 0 {
		d.Error = "Nothing was saved. Correct the marked fields."
	}
	return s.render(w, r, status, "monitor_form", page{Title: title, User: u, Tab: "monitors", D: d})
}

func (s *Server) monitorSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	p := r.PostForm
	n := func(k string) int {
		if v, err := strconv.Atoi(strings.TrimSpace(p.Get(k))); err == nil {
			return v
		}
		return -1
	}
	m := monitors.Monitor{ID: pathID(r, "id"), Workspace: u.Workspace.ID, Name: p.Get("name"), URL: p.Get("url"), Method: p.Get("method"), Expect: p.Get("expect"),
		Keyword: p.Get("keyword"), Every: n("every"), Timeout: n("timeout"), Redirects: n("redirects"), Threshold: n("threshold"), CertDays: n("cert_days")}
	if r.PathValue("id") != "" {
		if _, err := s.Repo.Get(r.Context(), m.Workspace, m.ID, false); err != nil {
			return err
		}
	}
	for _, c := range p["channel"] {
		id, _ := strconv.ParseInt(c, 10, 64)
		m.Channels = append(m.Channels, id)
	}

	// Rows are name, value and the name of the stored header they came from.
	var keep []string
	var rows []headerRow
	var headerErr string
	retype := false
	names, values, stored := p["hn"], p["hv"], p["hs"]
	for i, name := range names {
		if name = strings.TrimSpace(name); name == "" || i >= len(values) || i >= len(stored) {
			continue
		}
		was := strings.EqualFold(stored[i], name)
		rows = append(rows, headerRow{name, was})
		switch {
		case values[i] != "":
			m.Headers = append(m.Headers, monitors.Header{Name: name, Value: values[i]})
			retype = true
		case was:
			keep = append(keep, name)
		default:
			headerErr = "Enter a value for " + name + "."
		}
	}
	errs := monitors.Validate(&m)
	if len(m.Headers)+len(keep) > 20 {
		errs["headers"] = "Use up to 20 headers."
	}
	if headerErr != "" && errs["headers"] == "" {
		errs["headers"] = headerErr
	}
	if len(errs) == 0 {
		err := s.Repo.Save(r.Context(), &m, keep)
		if errors.Is(err, monitors.ErrReenter) {
			errs["headers"], retype = err.Error(), false
		} else if err != nil {
			return err
		}
	}
	if len(errs) > 0 {
		if retype { // secrets are never sent back to the page
			errs["headers"] = strings.TrimSpace(errs["headers"] + " Enter new header values again.")
		}
		return s.monitorFormView(w, r, u, http.StatusUnprocessableEntity, m, p, rows, errs)
	}
	s.Engine.Reload(m.ID)
	s.Enricher.Wake()
	s.flash(w, "Monitor saved", true)
	return redirect(w, r, "/w/%d/monitors/%d", m.Workspace, m.ID)
}

func (s *Server) monitorDelete(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	id := pathID(r, "id")
	if err := s.Repo.Delete(r.Context(), u.Workspace.ID, id); err != nil {
		return err
	}
	s.Engine.Reload(id)
	s.flash(w, "Monitor deleted. Its incidents and alerts are kept.", true)
	return redirect(w, r, "/w/%d/monitors", u.Workspace.ID)
}
