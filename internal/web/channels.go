package web

import (
	"database/sql"
	"errors"
	"monitor/internal/variables"
	"net/http"

	"monitor/internal/alert"
)

type channelView struct {
	alert.Channel
	Used string
	Last St
}

type channelsData struct {
	WS      int64
	List    []channelView
	CanEdit bool
}

func (s *Server) channelsPage(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	list, err := s.Channels.List(r.Context(), u.Workspace.ID)
	if err != nil {
		return err
	}
	d, c := channelsData{WS: u.Workspace.ID, CanEdit: u.Can(2)}, s.clock(u)
	for _, x := range list {
		v := channelView{Channel: x, Used: plural(int64(x.Monitors), "monitor", "monitors"), Last: quiet("Nothing sent yet")}
		var a AlertRow
		err := s.DB.R.QueryRowContext(r.Context(), "SELECT created,coalesce(done,0),coalesce(next_at,0),attempts,coalesce(error,'') FROM alerts WHERE channel_id=? ORDER BY id DESC LIMIT 1", x.ID).
			Scan(&a.At, &a.Done, &a.Next, &a.Attempts, &a.Error)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if err == nil {
			av := a.view(c)
			v.Last = av.State
			if a.Done > 0 && a.Error == "" {
				v.Last.Text += " " + av.Time
			}
		}
		d.List = append(d.List, v)
	}
	return s.render(w, r, http.StatusOK, "channels", page{Title: "Alert channels", User: u, Tab: "channels", D: d})
}

type channelFormData struct {
	Names                       []string
	WS, ID                      int64
	Name, Used, Help            string
	Kind                        int
	Fields                      []field
	Action, Back, Submit, Error string
}

func (s *Server) channelForm(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	c := alert.Channel{Kind: alert.Slack, Workspace: u.Workspace.ID}
	if r.FormValue("kind") == "2" {
		c.Kind = alert.Telegram
	}
	if r.PathValue("id") != "" {
		var err error
		if c, err = s.Channels.Get(r.Context(), u.Workspace.ID, pathID(r, "id")); err != nil {
			return err
		}
	}
	return s.channelFormView(w, r, u, http.StatusOK, c, nil)
}

func (s *Server) channelFormView(w http.ResponseWriter, r *http.Request, u ctxUser, status int, c alert.Channel, errs map[string]string) error {
	d := channelFormData{WS: u.Workspace.ID, ID: c.ID, Name: c.Name, Kind: c.Kind, Used: plural(int64(c.Monitors), "monitor", "monitors")}
	secret := ""
	if c.ID != 0 {
		secret = "Stored. Type to replace."
	}
	d.Fields = []field{{Name: "name", Label: "Name", Value: c.Name, Err: errs["name"], Hint: "Shown in the list of alerts, such as #ops-alerts."}}
	if c.Kind == alert.Slack {
		d.Help = "In Slack, create an app with an incoming webhook for the channel and copy its address."
		d.Fields = append(d.Fields, field{Name: "url", Label: "Webhook address", Type: "password", Err: errs["url"], Placeholder: secret, Optional: c.ID != 0, Auto: "new-password", Hint: "Starts with https://hooks.slack.com/. Stored encrypted."})
	} else {
		d.Help = "In Telegram, create a bot with @BotFather and add it to the chat that should receive alerts."
		d.Fields = append(d.Fields,
			field{Name: "token", Label: "Bot token", Type: "password", Err: errs["token"], Placeholder: secret, Optional: c.ID != 0, Auto: "new-password", Hint: "Stored encrypted."},
			field{Name: "chat", Label: "Chat", Value: c.Chat, Err: errs["chat"], Hint: "A chat number, such as -1001234567890, or a public channel name starting with @."})
	}
	names, err := s.variableNames(r, d.WS)
	if err != nil {
		return err
	}
	d.Names = names
	if r.Method == "GET" && c.HasRefs {
		for i, f := range d.Fields {
			val := map[string]string{"url": c.URL, "token": c.Token}[f.Name]
			if variables.Has(val) {
				d.Fields[i].Type = "text"
				d.Fields[i].Value = val
			}
		}
	}
	title := "Add " + c.KindName() + " channel"
	d.Submit, d.Action, d.Back = "Add channel", sprintf("/w/%d/channels/new", d.WS), sprintf("/w/%d/channels", d.WS)
	if c.ID != 0 {
		title, d.Submit, d.Action = "Edit "+c.KindName()+" channel", "Save changes", sprintf("/w/%d/channels/%d/edit", d.WS, c.ID)
	}
	if len(errs) > 0 {
		d.Error = "Nothing was saved. Correct the marked fields."
	}
	return s.render(w, r, status, "channel_form", page{Title: title, User: u, Tab: "channels", D: d})
}

func (s *Server) channelSave(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	c := alert.Channel{Workspace: u.Workspace.ID, Kind: alert.Slack}
	if r.PostFormValue("kind") == "2" {
		c.Kind = alert.Telegram
	}
	if r.PathValue("id") != "" {
		var err error
		if c, err = s.Channels.Get(r.Context(), u.Workspace.ID, pathID(r, "id")); err != nil {
			return err
		}
	}
	c.Name, c.Chat = r.PostFormValue("name"), r.PostFormValue("chat")
	if v := r.PostFormValue("url"); v != "" {
		c.URL = v
	}
	if v := r.PostFormValue("token"); v != "" {
		c.Token = v
	}
	errs := c.Validate()
	for k, value := range map[string]string{"url": c.URL, "chat": c.Chat, "token": c.Token} {
		if variables.Has(value) {
			delete(errs, k)
		}
	}
	if len(errs) > 0 {
		return s.channelFormView(w, r, u, http.StatusUnprocessableEntity, c, errs)
	}
	if err := s.Channels.SaveAs(r.Context(), &c, u.Can(3)); err != nil {
		var p variables.Problem
		if errors.As(err, &p) {
			key := "url"
			if c.Kind == alert.Telegram {
				key = "token"
			}
			return s.channelFormView(w, r, u, 422, c, map[string]string{key: p.Error()})
		}
		return err
	}
	s.flash(w, "Channel saved. Send a test message to check that it works.", true)
	return redirect(w, r, "/w/%d/channels", u.Workspace.ID)
}

func (s *Server) channelTest(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	c, err := s.Channels.Get(r.Context(), u.Workspace.ID, pathID(r, "id"))
	if err != nil {
		return err
	}
	if o := s.Outbox.Test(r.Context(), c); o.OK {
		s.flash(w, "Test message delivered to "+c.Name, true)
	} else {
		s.flash(w, "The test message was not delivered. "+o.Error, false)
	}
	return redirect(w, r, "/w/%d/channels", u.Workspace.ID)
}

func (s *Server) channelDelete(w http.ResponseWriter, r *http.Request, u ctxUser) error {
	if err := s.Channels.Delete(r.Context(), u.Workspace.ID, pathID(r, "id"), s.now().Unix()); err != nil {
		return err
	}
	s.flash(w, "Channel deleted", true)
	return redirect(w, r, "/w/%d/channels", u.Workspace.ID)
}
