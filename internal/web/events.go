package web

import (
	"context"
	"encoding/json"
	"math"
	"net/http"

	"monitor/internal/alert"
	"monitor/internal/check"
	"monitor/internal/engine"
)

type AlertRow struct {
	ID, At, Done, Next int64
	Kind, Attempts     int
	Channel, Error     string
}

// Event is an incident or a certificate warning with the alerts it caused.
type Event struct {
	Monitor     int64
	MonitorName string
	Deleted     bool
	At          int64
	Outage      *engine.Outage // nil for a certificate warning
	CertEnd     int64
	Renewed     bool
	Alerts      []AlertRow
}

// events returns the newest events before a cursor. Monitor 0 means all.
func (s *Server) events(ctx context.Context, workspace, monitor int64, before string, limit int) (evs []Event, next string, err error) {
	at, kind, id := int64(math.MaxInt64), int64(9), int64(0)
	if before != "" {
		sscanf(before, "%d.%d.%d", &at, &kind, &id)
	}
	rows, err := s.DB.R.QueryContext(ctx, `WITH mine AS (SELECT id,name,deleted FROM monitors WHERE workspace_id=?1 AND (?2=0 OR id=?2)),
		e(at,kind,id,monitor) AS (
			SELECT started,1,id,monitor_id FROM outages WHERE opened IS NOT NULL AND monitor_id IN (SELECT id FROM mine)
			UNION ALL
			SELECT min(created),2,min(id),monitor_id FROM alerts WHERE kind=3 AND monitor_id IN (SELECT id FROM mine) GROUP BY monitor_id,fingerprint)
		SELECT e.at,e.kind,e.id,m.id,m.name,m.deleted IS NOT NULL,
			coalesce(o.started,0),coalesce(o.ended,0),coalesce(o.opened,0),coalesce(o.fails,0),coalesce(o.code,0),coalesce(o.by_pause,0),
			coalesce(a.cert_end,0),a.fingerprint IS NOT NULL AND EXISTS(SELECT 1 FROM certificates c WHERE c.monitor_id=m.id AND c.fingerprint<>a.fingerprint)
		FROM e JOIN mine m ON m.id=e.monitor LEFT JOIN outages o ON e.kind=1 AND o.id=e.id LEFT JOIN alerts a ON e.kind=2 AND a.id=e.id
		WHERE (e.at,e.kind,e.id)<(?3,?4,?5) ORDER BY e.at DESC,e.kind DESC,e.id DESC LIMIT ?6`, workspace, monitor, at, kind, id, limit+1)
	if err != nil {
		return nil, "", err
	}
	defer rows.Close()
	var keys [][2]int64
	for rows.Next() {
		var e Event
		var o engine.Outage
		var k [2]int64
		if err := rows.Scan(&e.At, &k[0], &k[1], &e.Monitor, &e.MonitorName, &e.Deleted, &o.Started, &o.Ended, &o.Opened, &o.Fails, &o.Code, &o.ByPause, &e.CertEnd, &e.Renewed); err != nil {
			return nil, "", err
		}
		if k[0] == 1 {
			o.ID, o.Monitor, e.Outage = k[1], e.Monitor, &o
		}
		if len(evs) == limit {
			l := len(evs) - 1
			next = sprintf("%d.%d.%d", evs[l].At, keys[l][0], keys[l][1])
			break
		}
		evs, keys = append(evs, e), append(keys, k)
	}
	if err := rows.Err(); err != nil {
		return nil, "", err
	}
	rows.Close()
	if len(evs) == 0 {
		return nil, "", nil
	}
	return evs, next, s.loadAlerts(ctx, keys, evs)
}

// Match each page row by its kind and ID. Certificate warnings span channels.
// JSON binds the ordered page keys as one parameter, with no dynamic SQL.
func (s *Server) loadAlerts(ctx context.Context, keys [][2]int64, events []Event) error {
	data, _ := json.Marshal(keys)
	rows, err := s.DB.R.QueryContext(ctx, `WITH page(i,kind,id) AS (
        SELECT key,json_extract(value,'$[0]'),json_extract(value,'$[1]') FROM json_each(?)
    ), deliveries(i,id) AS (
        SELECT p.i,a.id FROM page p JOIN alerts a ON a.outage_id=p.id WHERE p.kind=1
        UNION ALL
        SELECT p.i,a.id FROM page p JOIN alerts first ON first.id=p.id
        JOIN alerts a ON a.monitor_id=first.monitor_id AND a.fingerprint=first.fingerprint
        WHERE p.kind=2 AND a.kind=3
    )
    SELECT d.i,a.id,a.created,coalesce(a.done,0),coalesce(a.next_at,0),a.kind,a.attempts,c.name,c.kind,coalesce(a.error,'')
    FROM deliveries d JOIN alerts a ON a.id=d.id JOIN channels c ON c.id=a.channel_id ORDER BY d.i,a.id`, string(data))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var i int
		var a AlertRow
		var c alert.Channel
		if err := rows.Scan(&i, &a.ID, &a.At, &a.Done, &a.Next, &a.Kind, &a.Attempts, &c.Name, &c.Kind, &a.Error); err != nil {
			return err
		}
		a.Channel = c.Name + " (" + c.KindName() + ")"
		events[i].Alerts = append(events[i].Alerts, a)
	}
	return rows.Err()
}

type alertView struct {
	Time, Text string
	State      St
}

type eventView struct {
	Time, Link, Monitor, Text string
	State                     St
	Alerts                    []alertView
}

func eventViews(evs []Event, c clock, names bool) (out []eventView) {
	for _, e := range evs {
		v := eventView{Time: c.when(e.At)}
		if names {
			v.Monitor = e.MonitorName
			if !e.Deleted {
				v.Link = sprintf("monitors/%d", e.Monitor)
			}
		}
		if o := e.Outage; o != nil {
			v.Text = check.Reason(o.Code)
			switch {
			case o.Ended == 0:
				v.State = bad("Open, " + alert.Span(c.now-o.Started))
			case o.ByPause:
				v.State = quiet("Ended when paused or changed")
			default:
				v.State = good("Recovered in " + alert.Span(o.Ended-o.Started))
			}
		} else {
			v.Text = "Certificate expires on " + c.date(e.CertEnd)
			switch {
			case e.Renewed:
				v.State = good("Renewed")
			case e.CertEnd <= c.now:
				v.State = bad("Expired")
			default:
				v.State = warn(daysLeft(e.CertEnd, c.now))
			}
		}
		for _, a := range e.Alerts {
			v.Alerts = append(v.Alerts, a.view(c))
		}
		out = append(out, v)
	}
	return
}

func (a AlertRow) view(c clock) alertView {
	v := alertView{Text: map[int]string{engine.AlertDown: "Down alert to ", engine.AlertRecovered: "Recovery alert to ", engine.AlertCert: "Expiry warning to "}[a.Kind] + a.Channel}
	at := a.At
	if a.Done > 0 {
		at = a.Done
	}
	v.Time = c.when(at)
	if a.Attempts > 1 {
		v.Text += sprintf(", %d attempts", a.Attempts)
	}
	switch {
	case a.Done > 0 && a.Error == "":
		v.State = good("Delivered")
	case a.Done > 0:
		v.State = bad(a.Error)
	case a.Attempts > 0:
		v.State = warn("Retrying at " + c.soon(a.Next) + ". " + a.Error)
	default:
		v.State = quiet("Waiting to be sent")
	}
	return v
}

type incidentsData struct {
	WS     int64
	Events []eventView
	Older  string
	Newest string
	Paged  bool
}

func (s *Server) incidentsPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	var monitor int64
	sscanf(r.FormValue("monitor"), "%d", &monitor)
	evs, next, err := s.events(r.Context(), u.Workspace.ID, monitor, r.FormValue("before"), 50)
	if err != nil {
		return err
	}
	d := incidentsData{WS: u.Workspace.ID, Events: eventViews(evs, s.clock(u), true), Paged: r.FormValue("before") != ""}
	d.Newest = sprintf("/w/%d/incidents", u.Workspace.ID)
	if monitor > 0 {
		d.Newest += sprintf("?monitor=%d", monitor)
	}
	if next != "" {
		d.Older = sprintf("/w/%d/incidents?before=%s", u.Workspace.ID, next)
		if monitor != 0 {
			d.Older += sprintf("&monitor=%d", monitor)
		}
	}
	return s.render(w, r, http.StatusOK, "incidents", page{Title: "Incidents and alerts", User: u, Tab: "incidents", D: d})
}
