package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"monitor/internal/check"
	"monitor/internal/engine"
)

// Outcome is the result of one delivery attempt.
type Outcome struct {
	OK, Permanent bool
	Code          int
	Error         string
	RetryAfter    time.Duration
}

// Span formats a duration with its one or two largest units.
func Span(seconds int64) string {
	switch s := max(seconds, 0); {
	case s < 60:
		return fmt.Sprintf("%d s", s)
	case s < 3600:
		return fmt.Sprintf("%d min", s/60)
	case s < 86400:
		if m := s / 60 % 60; m > 0 {
			return fmt.Sprintf("%d h %d min", s/3600, m)
		}
		return fmt.Sprintf("%d h", s/3600)
	default:
		d, h := s/86400, s/3600%24
		out := fmt.Sprintf("%d days", d)
		if d == 1 {
			out = "1 day"
		}
		if h > 0 {
			out += fmt.Sprintf(" %d h", h)
		}
		return out
	}
}

type message struct {
	kind                             int
	monitor                          string
	started, ended, certEnd, created int64
	code                             uint16
}

func (m message) text(now time.Time) string {
	switch m.kind {
	case engine.AlertDown:
		at, layout := time.Unix(m.started, 0).UTC(), "15:04"
		if at.Format(time.DateOnly) != now.UTC().Format(time.DateOnly) {
			layout = "2 Jan 15:04"
		}
		return fmt.Sprintf("%s is down: %s. Since %s UTC.", m.monitor, check.Reason(m.code), at.Format(layout))
	case engine.AlertRecovered:
		return fmt.Sprintf("%s has recovered. It was down for %s.", m.monitor, Span(m.ended-m.started))
	default:
		end := time.Unix(m.certEnd, 0).UTC()
		left := "in " + Span((m.certEnd-now.Unix())/86400*86400)
		if m.certEnd-now.Unix() < 86400 {
			left = "within a day"
		}
		if m.certEnd <= now.Unix() {
			return fmt.Sprintf("The certificate of %s expired on %s.", m.monitor, end.Format("2 Jan 2006"))
		}
		return fmt.Sprintf("The certificate of %s expires %s, on %s.", m.monitor, left, end.Format("2 Jan 2006"))
	}
}

// send posts a plain-text message. Errors never contain the channel's secrets.
func (o *Outbox) send(ctx context.Context, c Channel, text string) Outcome {
	templated := c.HasRefs
	if templated {
		var err error
		c, err = o.resolved(ctx, c)
		if err != nil {
			return Outcome{Permanent: true, Error: "Channel variables could not be resolved"}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	target, body := c.URL, map[string]any{}
	if c.Kind == Telegram { // without parse_mode the text is taken literally
		target = "https://api.telegram.org/bot" + c.Token + "/sendMessage"
		body = map[string]any{"chat_id": c.Chat, "text": text, "link_preview_options": map[string]bool{"is_disabled": true}}
	} else { // these three characters could otherwise form mentions such as <!channel>
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
		body = map[string]any{"text": esc, "mrkdwn": false, "unfurl_links": false}
	}
	b, err := json.Marshal(body)
	if err != nil {
		return Outcome{Permanent: true, Error: "Message could not be written"}
	}
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(b))
	if err != nil {
		return Outcome{Permanent: true, Error: "Channel address is not valid"}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.client().Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) { // its text would include the full address
			err = ue.Err
		}
		msg := redact(c, err.Error())
		if templated {
			msg = "Delivery failed"
		}
		if ctx.Err() != nil {
			msg = "No response within 10 seconds"
		}
		return Outcome{Error: msg}
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	out := Outcome{Code: resp.StatusCode}
	detail := strings.TrimSpace(string(reply))
	if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 {
		out.RetryAfter = time.Duration(min(s, 86400)) * time.Second
	}
	if c.Kind == Telegram {
		var t struct {
			OK          bool
			Description string
			Parameters  struct {
				RetryAfter int `json:"retry_after"`
			}
		}
		if json.Unmarshal(reply, &t) == nil {
			detail = t.Description
			if s := t.Parameters.RetryAfter; s > 0 {
				out.RetryAfter = time.Duration(min(s, 86400)) * time.Second
			}
			out.OK = resp.StatusCode == 200 && t.OK
		}
	} else {
		out.OK = resp.StatusCode == 200
	}
	if out.OK {
		return out
	}
	out.Error = fmt.Sprintf("%s answered with status %d", c.KindName(), resp.StatusCode)
	if !templated && detail != "" && !strings.HasPrefix(detail, "<") {
		out.Error += ": " + clip(redact(c, detail), 150)
	}
	out.Permanent = resp.StatusCode >= 300 && resp.StatusCode < 500 && resp.StatusCode != 408 && resp.StatusCode != 429
	return out
}

func redact(c Channel, s string) string {
	for _, secret := range []string{c.URL, c.Token} {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[hidden]")
		}
	}
	return s
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.Join(strings.Fields(s), " "), "?")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}
