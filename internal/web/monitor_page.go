package web

import (
	"context"
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"monitor/internal/alert"
	"monitor/internal/check"
	"monitor/internal/engine"
	"monitor/internal/enrich"
	"monitor/internal/monitors"
)

type tile struct {
	ID      int64
	Name    string
	Link    string
	State   St
	Beat    template.HTML
	Current bool
	order   int
}

type rangeLink struct {
	Text, Link string
	Current    bool
}

type kv struct{ K, V string }

// fold is a collapsed section whose closed row shows the state.
type fold struct {
	Key, Name string
	State     St
	Rows      []kv
	Note      string
	Records   []enrich.Record
}

type monitorData struct {
	WS                  int64
	Query               string
	Tiles               []tile
	Any                 bool // the workspace has monitors
	M                   *monitors.Monitor
	State               St
	Why, Back           string
	Ranges              []rangeLink
	Redirects           bool
	Chart               template.HTML
	Folds               []fold
	RangeName           string
	Stats               []kv
	Events              []eventView
	Older               string
	CanEdit             bool
	NoChannels, HasChan bool
}

func stateView(st engine.State) St {
	return St{map[engine.State]string{engine.Down: "down", engine.Failing: "failing", engine.Up: "up", engine.Pending: "wait", engine.Paused: "paused"}[st], st.String()}
}

func (s *Server) monitorPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	ctx, ws, now := r.Context(), u.Workspace.ID, s.now().Unix()
	q := strings.TrimSpace(r.FormValue("q"))
	rg := engine.Ranges[0]
	for _, x := range engine.Ranges {
		if x.Name == r.FormValue("r") {
			rg = x
		}
	}
	link := func(id int64, r string) string {
		v := url.Values{}
		if r != "24h" {
			v.Set("r", r)
		}
		if q != "" {
			v.Set("q", q)
		}
		l := sprintf("/w/%d/monitors/%d", ws, id)
		if len(v) > 0 {
			l += "?" + v.Encode()
		}
		return l
	}

	all, err := s.Repo.List(ctx, ws, "")
	if err != nil {
		return err
	}
	list := all
	if q != "" {
		if list, err = s.Repo.List(ctx, ws, q); err != nil {
			return err
		}
	}
	open, err := s.Engine.OpenOutages(ctx, ws)
	if err != nil {
		return err
	}
	expiring, err := enrich.ExpiringCerts(ctx, s.DB, ws, now)
	if err != nil {
		return err
	}
	d := monitorData{WS: ws, Query: q, Any: len(all) > 0, RangeName: rangeNames[rg.Name], CanEdit: u.Can(2)}
	d.Back = sprintf("/w/%d/monitors", ws)
	if q != "" {
		d.Back += "?" + url.Values{"q": {q}}.Encode()
	}

	down, failing := 0, 0
	for _, m := range all {
		switch engine.StateOf(m.Paused, open[m.ID], true) {
		case engine.Down:
			down++
		case engine.Failing:
			failing++
		}
	}
	for _, m := range list {
		cs, err := s.Engine.Trends.Last(ctx, m.ID, beats)
		if err != nil {
			return err
		}
		st := engine.StateOf(m.Paused, open[m.ID], len(cs) > 0)
		t := tile{ID: m.ID, Name: m.Name, Link: link(m.ID, rg.Name), State: stateView(st), Beat: heartbeat(cs, m.Paused, u.Location()), order: int(st) * 2}
		if _, soon := expiring[m.ID]; soon && st == engine.Up {
			t.State, t.order = warn("Certificate"), int(engine.Up)*2-1
		}
		d.Tiles = append(d.Tiles, t)
	}
	slices.SortStableFunc(d.Tiles, func(a, b tile) int { return a.order - b.order })

	id := pathID(r, "id")
	if r.PathValue("id") == "" && len(d.Tiles) > 0 {
		id = d.Tiles[0].ID
	}
	if r.PathValue("id") != "" || id != 0 {
		m, err := s.Repo.Get(ctx, ws, id, false)
		if err != nil {
			return err
		}
		d.M = &m
		if err := s.monitorDetail(ctx, u, &d, rg, open[id]); err != nil {
			return err
		}
		for i := range d.Tiles {
			d.Tiles[i].Current = d.Tiles[i].ID == id
		}
		for _, x := range engine.Ranges {
			d.Ranges = append(d.Ranges, rangeLink{rangeNames[x.Name], link(id, x.Name), x == rg})
		}
	}
	title := "Monitors"
	if d.M != nil {
		title = d.M.Name
	}
	return s.render(w, r, http.StatusOK, "monitors", page{Title: title, User: u, Tab: "monitors", D: d,
		Foot: []string{plural(int64(len(all)), "monitor", "monitors"), sprintf("%d down", down), sprintf("%d failing", failing)}})
}

func (s *Server) monitorDetail(ctx context.Context, u ctxUser, d *monitorData, rg engine.Range, o *engine.Outage) error {
	m, c := d.M, s.clock(u)
	bs, err := s.Engine.Trends.Buckets(ctx, m.ID, rg, c.now)
	if err != nil {
		return err
	}
	engine.MarkGaps(bs, m.Every, c.now)
	start := c.now - rg.Span
	outs, err := s.Engine.OutagesSince(ctx, m.ID, start)
	if err != nil {
		return err
	}
	last, err := s.Engine.Trends.Last(ctx, m.ID, 1)
	if err != nil {
		return err
	}
	d.State = stateView(engine.StateOf(m.Paused, o, len(last) > 0))
	switch {
	case o != nil:
		d.Why = check.Reason(o.Code) + ", since " + c.soon(o.Started)
	case len(last) == 0 && !m.Paused:
		d.Why = "Waiting for the first check"
	}
	d.HasChan = len(m.Channels) > 0
	d.Chart = trendChart(bs, outs, rg, c.now, u.Location())
	d.Redirects = hasRedirects(bs)
	sum := summarize(bs, outs, start, c.now)
	downtime, high := "None", "–"
	if sum.Downtime > 0 {
		downtime = alert.Span(sum.Downtime)
	}
	if sum.HighestP95 >= 0 {
		high = msText(sum.HighestP95)
	}
	d.Stats = []kv{{"Availability", sum.Availability}, {"Downtime", downtime}, {"Outages", sprintf("%d", sum.Outages)}, {"Highest 95th percentile", high}}

	cert, err := s.certFold(ctx, m, c)
	if err != nil {
		return err
	}
	domain, err := s.domainFold(ctx, m, c)
	if err != nil {
		return err
	}
	dns, err := s.dnsFold(ctx, m, c)
	if err != nil {
		return err
	}
	d.Folds = []fold{cert, domain, dns}
	evs, next, err := s.events(ctx, m.Workspace, m.ID, "", 20)
	if err != nil {
		return err
	}
	if next != "" {
		d.Older = sprintf("/w/%d/incidents?monitor=%d&before=%s", m.Workspace, m.ID, next)
	}
	d.Events = eventViews(evs, c, false)
	return nil
}

func colons(s string) string {
	if len(s)%2 == 1 {
		s = "0" + s
	}
	var p []string
	for i := 0; i < len(s); i += 2 {
		p = append(p, s[i:i+2])
	}
	return strings.Join(p, ":")
}

func list(ss []string) string {
	if len(ss) == 0 {
		return "None"
	}
	return strings.Join(ss, ", ")
}

func (s *Server) certFold(ctx context.Context, m *monitors.Monitor, c clock) (fold, error) {
	f := fold{Key: "tls", Name: "Certificate"}
	if !m.HTTPS() {
		f.State, f.Note = quiet("None, this monitor uses HTTP"), "Change the address to https:// to check a certificate."
		return f, nil
	}
	x, err := enrich.LoadCert(ctx, s.DB, m.ID)
	if err != nil {
		return f, err
	}
	if x == nil {
		f.State, f.Note = quiet("Not seen yet"), "Details appear after the first connection."
		return f, nil
	}
	left := daysLeft(x.NotAfter, c.now)
	switch {
	case x.NotAfter <= c.now:
		f.State = bad("Expired on " + c.date(x.NotAfter))
	case x.Error != "":
		f.State = bad(x.Error)
	case x.NotAfter-c.now <= int64(m.CertDays)*86400:
		f.State = warn("Valid until " + c.date(x.NotAfter) + " (" + left + ")")
	default:
		f.State = good("Valid until " + c.date(x.NotAfter) + " (" + left + ")")
	}
	f.Rows = []kv{
		{"Validity", c.date(x.NotBefore) + " to " + c.date(x.NotAfter)}, {"Subject", x.Subject}, {"Issuer", x.Issuer}, {"Alternative names", list(x.SANs)},
		{"Serial", colons(x.Serial)}, {"Protocol", x.Protocol}, {"Cipher", x.Cipher}, {"SHA-256 fingerprint", colons(hex.EncodeToString(x.Fingerprint))},
		{"Expiry warning", plural(int64(m.CertDays), "day", "days") + " before expiry, once per channel"},
	}
	return f, nil
}

func (s *Server) domainFold(ctx context.Context, m *monitors.Monitor, c clock) (fold, error) {
	f := fold{Key: "domain", Name: "Domain"}
	if m.IsIP() || !strings.Contains(m.Host(), ".") {
		f.State, f.Note = quiet("Not applicable"), "This address does not use a registered domain."
		return f, nil
	}
	x, err := enrich.LoadDomain(ctx, s.DB, m.Domain)
	if err != nil {
		return f, err
	}
	switch {
	case x == nil:
		f.State, f.Note = quiet("Not looked up yet"), "Details appear within a few minutes."
		return f, nil
	case x.Checked == 0:
		f.State, f.Note = quiet(x.Error), "No registration details are available."
		return f, nil
	case x.Expires == 0:
		f.State = good("Registered, expiry date not published")
	case x.Expires <= c.now:
		f.State = bad("Expired on " + c.date(x.Expires))
	default:
		f.State = good("Registered until " + c.date(x.Expires) + " (" + daysLeft(x.Expires, c.now) + ")")
		if x.Expires-c.now < 30*86400 {
			f.State.Class = "failing"
		}
	}
	day := func(t int64) string {
		if t == 0 {
			return "Not published"
		}
		return c.date(t)
	}
	registrar := x.Registrar
	if registrar == "" {
		registrar = "Not published"
	}
	f.Rows = []kv{{"Domain", x.Name}, {"Registrar", registrar}, {"Created", day(x.Created)}, {"Updated", day(x.Updated)}, {"Expires", day(x.Expires)},
		{"Status", list(x.Statuses)}, {"Nameservers", list(x.Nameservers)}, {"Source", "RDAP, checked " + c.when(x.Checked)}}
	if x.Error != "" {
		f.Rows = append(f.Rows, kv{"Last update failed", x.Error})
	}
	return f, nil
}

func (s *Server) dnsFold(ctx context.Context, m *monitors.Monitor, c clock) (fold, error) {
	f := fold{Key: "dns", Name: "DNS"}
	if m.IsIP() || !strings.Contains(m.Host(), ".") {
		f.State, f.Note = quiet("Not applicable"), "Only full names, such as www.example.com, are looked up."
		return f, nil
	}
	x, err := enrich.LoadDNS(ctx, s.DB, m.ID)
	if err != nil {
		return f, err
	}
	if x == nil {
		f.State, f.Note = quiet("Not looked up yet"), "Details appear within a minute."
		return f, nil
	}
	f.State = good("Resolves, unchanged since " + c.date(x.Changed))
	if x.Error != "" {
		f.State = bad(x.Error)
	}
	f.Rows = []kv{{"Resolver", x.Resolver}, {"Checked", c.when(x.Checked)}, {"Last changed", c.when(x.Changed)}, {"Lookup time", msText(x.Ms)}}
	f.Records = x.Records
	return f, nil
}

func (s *Server) monitorCheck(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	m, err := s.Repo.Get(r.Context(), u.Workspace.ID, pathID(r, "id"), false)
	if err != nil {
		return err
	}
	if m.Paused {
		s.flash(w, "This monitor is paused. Resume it to run checks.", false)
	} else {
		s.Engine.CheckNow(m.ID)
		s.flash(w, "Check started. The result appears here shortly.", true)
	}
	return redirect(w, r, "/w/%d/monitors/%d", u.Workspace.ID, m.ID)
}

func (s *Server) monitorPause(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	id, on := pathID(r, "id"), strings.HasSuffix(r.URL.Path, "/pause")
	if err := s.Engine.Pause(r.Context(), u.Workspace.ID, id, on); err != nil {
		return err
	}
	s.flash(w, map[bool]string{true: "Monitor paused", false: "Monitor resumed"}[on], true)
	return redirect(w, r, "/w/%d/monitors/%d", u.Workspace.ID, id)
}
