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
	"monitor/internal/variables"
)

type headerRow struct {
	Template string
	Name     string
	Stored   bool
}

type channelBox struct {
	alert.Channel
	Checked bool
}

type monitorFormData struct {
	BodyTemplate                string
	Names                       []string
	WS, ID                      int64
	Name                        string
	Rows                        [][]field
	Headers                     []headerRow
	HeadersErr                  string
	ShowHeaders                 bool
	StoredBody, RemoveBody      bool
	BodyErr                     string
	Channels                    []channelBox
	Action, Back, Submit, Error string
}

func (s *Server) monitorForm(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	m := monitors.Defaults()
	m.Workspace = u.Workspace.ID
	if r.PathValue("id") != "" {
		var err error
		if m, err = s.Repo.Get(r.Context(), u.Workspace.ID, pathID(r, "id"), true); err != nil {
			return err
		}
	}
	v := url.Values{"name": {m.Name}, "url": {m.Address()}, "method": {m.Method}, "expect": {m.Expect}, "keyword": {m.Keyword}}
	for k, n := range map[string]int{"every": m.Every, "timeout": m.Timeout, "redirects": m.Redirects, "threshold": m.Threshold, "cert_days": m.CertDays} {
		v.Set(k, strconv.Itoa(n))
	}
	var hs []headerRow
	for _, h := range m.Headers {
		row := headerRow{Name: h.Name, Stored: true}
		if m.HasRefs && variables.Has(h.Value) {
			row.Template = h.Value
		}
		hs = append(hs, row)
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
	address := f("url", "Address", "text", "", 0, 0)
	address.Placeholder = "https://"
	keyword := f("keyword", "Response contains", "", "", 0, 0)
	keyword.Placeholder, keyword.Optional = "Optional", true
	d := monitorFormData{WS: u.Workspace.ID, ID: m.ID, Name: m.Name, Headers: append(hs, headerRow{}, headerRow{}), HeadersErr: errs["headers"], Rows: [][]field{
		{f("name", "Name", "", "", 0, 0)},
		{address},
		{method, f("every", "Check interval (s)", "number", "", 30, monitors.MaxInterval), f("timeout", "Timeout (s)", "number", "Shorter than the interval", 1, monitors.MaxInterval-1)},
		{f("expect", "Expected status", "", "Example 200-299,404", 0, 0), keyword, f("threshold", "Consecutive failures", "number", "Before opening an incident", 1, 20)},
		{f("redirects", "Maximum redirects", "number", "0 disables redirects", 0, 10), f("cert_days", "Certificate warning (days)", "number", "Before expiry", 1, 90)},
	}}
	d.Names, err = s.variableNames(r, d.WS)
	if err != nil {
		return err
	}
	if r.Method == "GET" && m.HasRefs && variables.Has(m.Body) {
		d.BodyTemplate = m.Body
	}
	d.StoredBody, d.RemoveBody, d.BodyErr = m.HasBody, v.Has("remove_body"), errs["body"]
	d.ShowHeaders = d.HeadersErr != ""
	for _, h := range hs {
		if h.Name != "" {
			d.ShowHeaders = true
		}
	}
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
	// Native forms submit CRLF, while the dialog submits LF.
	m.Body = strings.ReplaceAll(p.Get("body"), "\r\n", "\n")
	storedBody := false
	if r.PathValue("id") != "" {
		old, err := s.Repo.Get(r.Context(), m.Workspace, m.ID, false)
		if err != nil {
			return err
		}
		storedBody = old.HasBody
		m.HasBody = storedBody && !p.Has("remove_body")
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
		rows = append(rows, headerRow{Name: name, Stored: was})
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
	if p.Has("remove_body") && m.Body != "" {
		errs["body"] = "Either remove the stored body or enter a replacement."
	}
	if len(m.Headers)+len(keep) > 20 {
		errs["headers"] = "Use up to 20 headers."
	}
	if headerErr != "" && errs["headers"] == "" {
		errs["headers"] = headerErr
	}
	if len(errs) == 0 {
		err := s.Repo.SaveAs(r.Context(), &m, keep, u.Can(3))
		var problem variables.Problem
		if errors.As(err, &problem) {
			errs["url"] = problem.Error()
		}
		if errors.Is(err, monitors.ErrReenter) {
			errs["headers"], retype = monitors.ErrReenter.Error(), false
		}
		if errors.Is(err, monitors.ErrReenterBody) {
			errs["body"] = monitors.ErrReenterBody.Error()
		}
		if err != nil && len(errs) == 0 {
			return err
		}
	}
	if len(errs) > 0 {
		m.HasBody = storedBody
		if p.Get("body") != "" && errs["body"] == "" {
			errs["body"] = "Enter the request body again."
		}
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
	s.DNSCache.Forget(u.Workspace.ID, id)
	s.Engine.Reload(id)
	s.flash(w, "Monitor deleted. Its incidents and alerts are kept.", true)
	return redirect(w, r, "/w/%d/monitors", u.Workspace.ID)
}
