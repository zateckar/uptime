// Package alert stores alert channels and delivers alerts to them.
package alert

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"monitor/internal/monitors"
	"monitor/internal/secret"
	"monitor/internal/store"
)

const (
	Slack = iota + 1
	Telegram
)

// Config holds the secret part of a channel.
type Config struct {
	URL   string `json:"url,omitempty"`   // Slack
	Token string `json:"token,omitempty"` // Telegram
	Chat  string `json:"chat,omitempty"`  // Telegram
}

type Channel struct {
	ID, Workspace int64
	Kind          int
	Name          string
	Config
	Monitors int // how many monitors use it
}

func (c Channel) KindName() string {
	if c.Kind == Telegram {
		return "Telegram"
	}
	return "Slack"
}

var (
	tokenRe = regexp.MustCompile(`^[0-9]+:[A-Za-z0-9_-]{30,}$`)
	chatRe  = regexp.MustCompile(`^(-?[0-9]{1,20}|@[A-Za-z0-9_]{5,64})$`)
)

// Validate normalises c and returns one message per invalid field.
func (c *Channel) Validate() map[string]string {
	e := map[string]string{}
	c.Name, c.URL, c.Token, c.Chat = strings.TrimSpace(c.Name), strings.TrimSpace(c.URL), strings.TrimSpace(c.Token), strings.TrimSpace(c.Chat)
	if c.Name == "" || len(c.Name) > 100 {
		e["name"] = "Enter a name of up to 100 characters."
	}
	switch c.Kind {
	case Slack:
		c.Token, c.Chat = "", ""
		u, err := url.Parse(c.URL)
		if err != nil || u.Scheme != "https" || u.Host != "hooks.slack.com" || u.User != nil || len(u.Path) < 2 {
			e["url"] = "Enter the webhook address from Slack. It starts with https://hooks.slack.com/."
		}
	case Telegram:
		c.URL = ""
		if !tokenRe.MatchString(c.Token) {
			e["token"] = "Enter the bot token from @BotFather, such as 123456:ABC-DEF..."
		}
		if !chatRe.MatchString(c.Chat) {
			e["chat"] = "Enter a chat number, such as -1001234567890, or a channel name starting with @."
		}
	default:
		e["kind"] = "Choose Slack or Telegram."
	}
	return e
}

// Channels stores alert channels. Configs are encrypted.
type Channels struct {
	DB  *store.DB
	Box *secret.Box
}

func row(id int64) string { return strconv.FormatInt(id, 10) }

const channelSQL = `SELECT id,workspace_id,kind,name,config,(SELECT count(*) FROM monitor_channels mc WHERE mc.channel_id=channels.id) FROM channels WHERE `

func (s *Channels) scan(r interface{ Scan(...any) error }) (c Channel, err error) {
	var sealed []byte
	if err = r.Scan(&c.ID, &c.Workspace, &c.Kind, &c.Name, &sealed, &c.Monitors); err != nil || sealed == nil {
		return
	}
	plain, err := s.Box.Open("channel", row(c.ID), sealed)
	if err == nil {
		err = json.Unmarshal(plain, &c.Config)
	}
	return
}

func (s *Channels) List(ctx context.Context, workspace int64) (out []Channel, err error) {
	rows, err := s.DB.R.QueryContext(ctx, channelSQL+"workspace_id=? AND deleted IS NULL ORDER BY name COLLATE NOCASE,id", workspace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		c, err := s.scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Channels) Get(ctx context.Context, workspace, id int64) (Channel, error) {
	c, err := s.scan(s.DB.R.QueryRowContext(ctx, channelSQL+"id=? AND workspace_id=? AND deleted IS NULL", id, workspace))
	if err == sql.ErrNoRows {
		err = monitors.ErrNotFound
	}
	return c, err
}

func (s *Channels) Save(ctx context.Context, c *Channel) error {
	plain, err := json.Marshal(c.Config)
	if err != nil {
		return err
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if c.ID == 0 {
			res, err := tx.Exec("INSERT INTO channels(workspace_id,kind,name) VALUES(?,?,?)", c.Workspace, c.Kind, c.Name)
			if err != nil {
				return err
			}
			c.ID, _ = res.LastInsertId()
		}
		res, err := tx.Exec("UPDATE channels SET name=?,config=? WHERE id=? AND workspace_id=? AND deleted IS NULL", c.Name, s.Box.Seal("channel", row(c.ID), plain), c.ID, c.Workspace)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return monitors.ErrNotFound
		}
		return nil
	})
}

// Delete erases the secrets and stops pending alerts. The name stays, because
// past alerts refer to it.
func (s *Channels) Delete(ctx context.Context, workspace, id, now int64) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.Exec("UPDATE channels SET deleted=?,config=NULL WHERE id=? AND workspace_id=? AND deleted IS NULL", now, id, workspace)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return monitors.ErrNotFound
		}
		if _, err := tx.Exec("DELETE FROM monitor_channels WHERE channel_id=?", id); err != nil {
			return err
		}
		_, err = tx.Exec("UPDATE alerts SET next_at=NULL,done=?,error='Channel deleted' WHERE channel_id=? AND next_at IS NOT NULL", now, id)
		return err
	})
}
