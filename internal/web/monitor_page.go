package web

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"monitor/internal/alert"
	"monitor/internal/check"
	"monitor/internal/engine"
	"monitor/internal/enrich"
	"monitor/internal/monitors"
)

type tile struct {
	Availability string
	Health       string
	ID           int64
	Name, URL    string
	Link         string
	State        St
	checks       []check.Check
	Paused       bool
	loc          *time.Location
	Current      bool
	order        int
}

func (t tile) Beat() template.HTML {
	return heartbeat(t.checks, t.Paused, t.loc)
}

type rangeLink struct {
	Text, Link string
	Current    bool
}

type kv struct{ K, V string }

// fold is a collapsed section whose closed row shows the state.
type fold struct {
	Key, Name        string
	State            St
	Rows             []kv
	Note             string
	Records          []enrich.Record
	RefreshURL, Wait string
	Open             bool
}

type monitorData struct {
	Metric, MetricLabel, StaticURL string
	Metrics                        []rangeLink
	Static, Legacy                 bool
	ChartVersion                   string
	Series                         string `json:"-"`
	WS                             int64
	Query                          string
	Tiles                          []tile
	Any                            bool // the workspace has monitors
	M                              *monitors.Monitor
	State                          St
	Why                            string
	Ranges                         []rangeLink
	Redirects                      bool
	Buckets                        []engine.Bucket
	Outages                        []engine.Outage
	Range                          engine.Range
	Now                            int64
	loc                            *time.Location
	Folds                          []fold
	RangeName                      string
	Interval                       string
	RangeKey                       string
	Stats                          []kv
	Events                         []eventView
	Older                          string
	CanEdit                        bool
	HasChan                        bool
}

func (d monitorData) Chart() template.HTML {
	s := trendChart(d.Buckets, d.Outages, d.Range, d.Now, d.loc)
	return template.HTML(strings.ReplaceAll(string(s), "95th percentile", d.MetricLabel))
}

// Include the user's time zone explicitly because loc is private.
// The detail and the sidebar can change independently.
func (d monitorData) liveInputs(name, zone string) any {
	if name == "detail" {
		d.Tiles = nil
		d.Buckets, d.Outages, d.Now = nil, nil, 0
		return []any{zone, d}
	}
	// Heartbeats use only timestamps and status codes. Include the count
	// to keep adjacent monitors' samples distinct.
	samples := make([]byte, 0, len(d.Tiles)*(1+beats*10))
	for _, t := range d.Tiles {
		samples = append(samples, byte(len(t.checks)))
		for _, c := range t.checks {
			samples = binary.LittleEndian.AppendUint64(samples, uint64(c.At))
			samples = binary.LittleEndian.AppendUint16(samples, c.Code)
		}
	}
	return []any{zone, d.WS, d.RangeKey, d.Tiles, samples}
}

// A pause or target edit can close an incident without a passing check.
func latestState(paused bool, o *engine.Outage, cs []check.Check) engine.State {
	st := engine.StateOf(paused, o, len(cs) > 0)
	if st == engine.Up && !cs[len(cs)-1].OK() {
		return engine.Failing
	}
	return st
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
	metric := "p95"
	if v := r.FormValue("metric"); v == "p50" || v == "max" {
		metric = v
	}
	static := r.FormValue("static") == "1"
	link := func(id int64, r string) string {
		v := url.Values{}
		if metric != "p95" {
			v.Set("metric", metric)
		}
		if static {
			v.Set("static", "1")
		}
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

	id := pathID(r, "id")
	if id != 0 && r.URL.Query().Has("samples") {
		return s.chartSamples(w, r, ws, id, now)
	}
	switching := r.Header.Get("X-Live") == "switch" && id != 0
	var only int64
	if switching {
		only = id
	}
	all, err := s.Repo.List(ctx, ws, only)
	if err != nil {
		return err
	}
	day := engine.Ranges[0]
	start := now - day.Span
	open, history, err := s.Engine.WorkspaceOutages(ctx, ws, start)
	if err != nil {
		return err
	}
	var expiring map[int64]int
	if !switching {
		expiring, err = enrich.ExpiringCerts(ctx, s.DB, ws, now)
		if err != nil {
			return err
		}
	}
	d := monitorData{WS: ws, Query: q, Any: len(all) > 0, RangeName: rangeNames[rg.Name], Interval: intervalLabel(rg.Step), CanEdit: u.Can(2)}
	d.RangeKey = rg.Name
	d.Static, d.Metric = static, metric
	d.MetricLabel = metricNames[metric]
	if rg.Raw() {
		d.MetricLabel = "Response time"
	}
	filter := strings.ToLower(q)
	var ids []int64
	var list []*monitors.Monitor
	for i := range all {
		m := &all[i].Monitor
		match := !switching && (filter == "" || strings.Contains(strings.ToLower(m.Name), filter) || strings.Contains(strings.ToLower(m.URL), filter))
		if match {
			list = append(list, m)
		}
		if !switching || m.ID == id {
			ids = append(ids, m.ID)
		}
	}
	recent, err := s.Engine.Trends.LastBatch(ctx, ids, beats, now)
	if err != nil {
		return err
	}
	down, failing := 0, 0
	for _, m := range all {
		switch latestState(m.Paused, open[m.ID], recent[m.ID]) {
		case engine.Down:
			down++
		case engine.Failing:
			failing++
		}
	}
	// With no outages, any measured time is 100%. Read full coverage
	// only for outages or a failure recorded during the page read.
	var need []int64
	for _, m := range list {
		cs := recent[m.ID]
		if len(history[m.ID]) > 0 || slices.ContainsFunc(cs, func(c check.Check) bool { return !c.OK() && c.At >= start }) {
			need = append(need, m.ID)
		}
	}
	coverage, err := s.Engine.Trends.DayCoverage(ctx, need, now)
	if err != nil {
		return err
	}
	for _, m := range list {
		cs := recent[m.ID]
		st := latestState(m.Paused, open[m.ID], cs)
		t := tile{ID: m.ID, Name: m.Name, URL: m.Address(), Link: link(m.ID, rg.Name), State: stateView(st), checks: cs, Paused: m.Paused, loc: u.Location(), order: int(st) * 2}
		t.Health = t.State.Class
		t.Availability = "–"
		if bs, ok := coverage[m.ID]; ok {
			engine.MarkGaps(bs, m.Every, now)
			t.Availability = summarize(bs, history[m.ID], start, now).badge()
		} else if len(cs) > 0 && cs[len(cs)-1].At >= start {
			t.Availability = "100%"
		}
		if _, soon := expiring[m.ID]; soon && st == engine.Up {
			t.State, t.order = warn("Certificate"), int(engine.Up)*2-1
		}
		d.Tiles = append(d.Tiles, t)
	}
	slices.SortStableFunc(d.Tiles, func(a, b tile) int { return a.order - b.order })

	if r.PathValue("id") == "" && len(d.Tiles) > 0 {
		id = d.Tiles[0].ID
	}
	if r.PathValue("id") != "" || id != 0 {
		i := slices.IndexFunc(all, func(m monitors.Summary) bool { return m.ID == id })
		if i < 0 {
			return monitors.ErrNotFound
		}
		m := &all[i].Monitor
		d.M, d.HasChan = m, all[i].HasChannel
		var cursor string
		if !switching && r.Header.Get("X-Live") != "" {
			cursor = r.Header.Get("X-Chart")
		}
		if err := s.monitorDetail(ctx, u, &d, rg, open[id], recent[id], cursor); err != nil {
			return err
		}
		if !m.IsIP() && strings.Contains(m.Host(), ".") {
			for i := range d.Folds {
				f := &d.Folds[i]
				f.Open = r.URL.Query().Get("open") == f.Key
				if d.CanEdit && !m.Paused && f.Key != "tls" {
					v := url.Values{"kind": {f.Key}, "r": {rg.Name}, "q": {q}}
					if metric != "p95" {
						v.Set("metric", metric)
					}
					f.RefreshURL = sprintf("/w/%d/monitors/%d/refresh?", ws, id) + v.Encode()
				}
			}
		}
		for i := range d.Tiles {
			d.Tiles[i].Current = d.Tiles[i].ID == id
		}
		for _, i := range []int{4, 5, 0, 1, 2, 3} {
			x := engine.Ranges[i]
			d.Ranges = append(d.Ranges, rangeLink{rangeNames[x.Name], link(id, x.Name), x == rg})
		}
		d.StaticURL = withQuery(link(id, rg.Name), "static", "1")
		if !rg.Raw() {
			for _, key := range []string{"p50", "p95", "max"} {
				d.Metrics = append(d.Metrics, rangeLink{metricNames[key], withQuery(link(id, rg.Name), "metric", key), key == metric})
			}
		}
	}
	title := "Monitors"
	if d.M != nil {
		title = d.M.Name
	}
	return s.render(w, r, http.StatusOK, "monitors", page{Title: title, User: u, Tab: "monitors", D: d,
		Foot: []string{plural(int64(len(all)), "monitor", "monitors"), sprintf("%d down", down), sprintf("%d failing", failing)}})
}

func (s *Server) monitorDetail(ctx context.Context, u ctxUser, d *monitorData, rg engine.Range, o *engine.Outage, cs []check.Check, cursor string) error {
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
	d.State = stateView(latestState(m.Paused, o, cs))
	switch {
	case o != nil:
		d.Why = check.Reason(o.Code) + ", since " + c.soon(o.Started)
	case len(cs) == 0 && !m.Paused:
		d.State.Text = "Waiting for the first check"
	}

	d.Range, d.loc = rg, c.loc
	sum := summarize(bs, outs, start, c.now)
	peak := prepareChart(d, bs, outs, c.now, cursor)
	downtime, high := "None", "–"
	if sum.Downtime > 0 {
		downtime = alert.Span(sum.Downtime)
	}
	if peak >= 0 {
		high = msText(peak)
	}
	label := map[string]string{"p95": "Highest 95th percentile", "p50": "Highest median", "max": "Maximum response time"}[d.Metric]
	if rg.Raw() {
		label = "Maximum response time"
	}
	d.Stats = []kv{{"Availability", sum.Availability}, {"Downtime", downtime}, {"Outages", sprintf("%d", sum.Outages)}, {label, high}}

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
	if d.CanEdit && !m.Paused {
		requests, err := s.Enricher.Refreshes(ctx, m.ID)
		if err != nil {
			return err
		}
		for i := range d.Folds {
			f := &d.Folds[i]
			if r, ok := requests[f.Key]; ok {
				if r.Pending {
					f.Wait = "Refresh queued"
				} else {
					f.Wait = "Available at " + c.at(r.Next).Format("15:04:05")
				}
			}
		}
	}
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

func (c clock) successful(at int64) kv {
	value := "No successful check recorded"
	if at != 0 {
		value = c.at(at).Format("2 Jan 2006 15:04:05")
	}
	return kv{"Last successful check", value}
}

func (f *fold) stale(reason string) {
	f.State.Text = "Stale · " + f.State.Text
	if f.State.Class != "down" {
		f.State.Class = "failing"
	}
	f.Note = reason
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
	if x.Missed {
		f.stale("The latest check received no certificate. Showing the last certificate seen.")
	}
	f.Rows = []kv{c.successful(x.Verified)}
	if x.Seen != x.Verified {
		f.Rows = append(f.Rows, kv{"Last seen", c.at(x.Seen).Format("2 Jan 2006 15:04:05")})
	}
	f.Rows = append(f.Rows, []kv{
		{"Validity", c.date(x.NotBefore) + " to " + c.date(x.NotAfter)}, {"Subject", x.Subject}, {"Issuer", x.Issuer}, {"Alternative names", list(x.SANs)},
		{"Serial", colons(x.Serial)}, {"Protocol", x.Protocol}, {"Cipher", x.Cipher}, {"SHA-256 fingerprint", colons(hex.EncodeToString(x.Fingerprint))},
		{"Expiry warning", plural(int64(m.CertDays), "day", "days") + " before expiry, once per channel"},
	}...)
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
	f.Rows = []kv{c.successful(x.Checked), {"Domain", x.Name}, {"Registrar", registrar}, {"Created", day(x.Created)}, {"Updated", day(x.Updated)}, {"Expires", day(x.Expires)},
		{"Status", list(x.Statuses)}, {"Nameservers", list(x.Nameservers)}, {"Source", "RDAP"}}
	if x.Error != "" {
		f.stale("Last update failed. " + x.Error + ". Showing the previous registration details.")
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
	info := s.DNSCache.Latest(m)
	var timing string
	if !info.At.IsZero() {
		timing = sprintf("%.1f ms", float64(info.Duration)/float64(time.Millisecond))
		if info.Duration < time.Millisecond {
			timing = "<1 ms"
		}
		label := "Probe DNS lookup"
		if info.Refresh {
			label = "Background DNS refresh"
		}
		value := sprintf("%.3f ms", float64(info.Duration)/float64(time.Millisecond))
		if info.Failed {
			value += " (failed)"
		}
		f.Rows = append(f.Rows, kv{label, value}, kv{"Lookup at", c.at(info.At.Unix()).Format("2 Jan 2006 15:04:05")})
		if info.Resolver != "" {
			f.Rows = append(f.Rows, kv{"Probe resolver", info.Resolver})
		}
	}
	if x == nil {
		f.State, f.Note = quiet("Not looked up yet"), "Details appear within a minute."
		if timing != "" {
			f.State = good("Resolves · " + timing)
			if info.Failed {
				f.State = warn("Probe DNS lookup failed · " + timing)
			}
			f.Note = "Waiting for the DNS record inventory."
		}
		return f, nil
	}
	f.State = good("Resolves, unchanged since " + c.date(x.Changed))
	if timing != "" {
		f.State.Text += " · " + timing
		if info.Failed {
			f.State = warn("Probe DNS lookup failed · " + timing)
		}
	}
	f.Rows = append(f.Rows, c.successful(x.Succeeded))
	if x.Error != "" {
		f.State = bad(x.Error)
		f.Rows = append(f.Rows, kv{"Last attempt", c.when(x.Checked)})
		if len(x.Records) > 0 {
			f.stale("Showing the previous DNS records. Failed lookups retry after five minutes.")
		}
	}
	if len(x.Records) > 0 {
		f.Rows = append(f.Rows, kv{"Last changed", c.when(x.Changed)})
	}
	f.Rows = append(f.Rows, kv{"Record resolver", x.Resolver}, kv{"Record lookup time", msText(x.Ms)})
	f.Records = x.Records
	return f, nil
}

func (s *Server) monitorRefresh(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	m, err := s.Repo.Get(r.Context(), u.Workspace.ID, pathID(r, "id"), false)
	if err != nil {
		return err
	}
	query := r.URL.Query()
	kind := query.Get("kind")
	if m.Paused {
		s.flash(w, "Resume this monitor before refreshing its details.", false)
	} else {
		queued, err := s.Enricher.Request(r.Context(), m, kind)
		if err != nil {
			return err
		}
		if !queued {
			s.flash(w, "A refresh was already requested. Please wait five minutes between requests.", false)
		}
	}
	v := url.Values{"open": {kind}}
	if metric := query.Get("metric"); metric == "p50" || metric == "max" {
		v.Set("metric", metric)
	}
	if q := query.Get("q"); q != "" {
		v.Set("q", q)
	}
	if rg := query.Get("r"); rg != "" && rg != "24h" {
		v.Set("r", rg)
	}
	return redirect(w, r, "/w/%d/monitors/%d?%s#validity", m.Workspace, m.ID, v.Encode())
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
	if on {
		s.DNSCache.Forget(u.Workspace.ID, id)
	}
	s.flash(w, map[bool]string{true: "Monitor paused", false: "Monitor resumed"}[on], true)
	return redirect(w, r, "/w/%d/monitors/%d", u.Workspace.ID, id)
}
