package web

import (
	"bytes"
	"crypto/sha256"
	"io"
	"monitor/internal/auth"
	"monitor/internal/secret"
	"monitor/internal/variables"
	"net/http"
	"strings"
	"testing"
)

func TestVariableLifecycle(t *testing.T) {
	a := newApp(t)
	owner, editor := a.user("owner", false), a.user("editor", false)
	ws := a.workspace("Shop", owner)
	a.join(ws, editor, auth.Editor)
	a.workspace("Other", owner)
	const path = "/w/1/variables"
	const value = "hidden+value&123"
	has(t, owner.post(path+"/new", "name", "HOST", "value", "id.example.com"), 303)
	has(t, owner.post(path+"/new", "name", "TOKEN", "value", value, "secret", "on", "rules", "*realms/standard/.well-known*"), 303)
	has(t, owner.post(path+"/new", "name", "TOKEN", "value", "other"), 422)
	for _, p := range []string{path, path + "/2/edit"} {
		lacks(t, owner.get(p), value)
	}
	has(t, editor.get(path), 200, "TOKEN", "id.example.com")
	lacks(t, editor.get(path), value, "Reveal")
	const target = "https://{{HOST}}/realms/standard/.well-known/openid?token={{TOKEN}}"
	args := form("url", target, "method", "POST", "hn", "Authorization", "hv", "Bearer {{TOKEN}}", "hs", "", "hn", "Content-Type", "hv", "application/json", "hs", "", "body", `{"value":"{{TOKEN}}"}`)
	has(t, editor.post("/w/1/monitors/new", args...), 422, "first destination")
	has(t, owner.post("/w/1/monitors/new", args...), 303)
	has(t, owner.get(path+"/2/edit"), 200, "id.example.com", "Shop (monitor)")
	for _, p := range []string{"/w/1/monitors/1", "/w/1/monitors/1/edit"} {
		w := editor.get(p)
		has(t, w, 200, "{{HOST}}", "{{TOKEN}}")
		lacks(t, w, value, "hidden%2Bvalue")
	}
	m, err := a.Repo.ActiveOne(ctx, 1)
	if err != nil || len(m.SecretValues) != 1 || m.SecretValues[0] != value || m.URL != "https://id.example.com/realms/standard/.well-known/openid?token=hidden%2Bvalue%26123" || m.Headers[0].Value != "Bearer "+value || !strings.Contains(m.Body, "hidden+value") {
		t.Fatalf("%+v %v", m, err)
	}
	if a.count("monitors WHERE url LIKE '%hidden%'") != 0 {
		t.Fatal("secret stored in URL")
	}
	for _, url := range []string{"https://bad.example.com/realms/standard/.well-known", "https://id.example.com/other", "https://{{TOKEN}}.example.com/", "https://example.com/{{MISSING}}"} {
		has(t, editor.post("/w/1/monitors/new", form("url", url, "hn", "Authorization", "hv", "{{TOKEN}}", "hs", "")...), 422)
	}
	has(t, owner.post("/w/2/monitors/new", args...), 422)
	has(t, owner.post(path+"/2/delete"), 422, "Remove all references")
	has(t, owner.post(path+"/1/edit", "name", "HOST", "value", "evil.example.org"), 422)
	has(t, owner.post(path+"/2/edit", "name", "KEY", "rules", "*realms/standard/.well-known*\nid.example.com"), 303)
	has(t, owner.get("/w/1/monitors/1/edit"), 200, "{{KEY}}")
	has(t, owner.post(path+"/2/edit", "name", "KEY", "rules", "*.example.com", "value", "new-token"), 303)
	fresh, err := a.Repo.ActiveOne(ctx, 1)
	if err != nil || fresh.Revision <= m.Revision || fresh.Headers[0].Value != "Bearer new-token" || !strings.Contains(fresh.URL, "token=new-token") {
		t.Fatal(err, fresh)
	}
	has(t, owner.post("/w/1/monitors/1/delete"), 303)
	has(t, owner.post(path+"/2/delete"), 303)
}
func TestRevealCredential(t *testing.T) {
	a := newApp(t)
	owner, editor := a.user("owner", false), a.user("editor", true)
	ws := a.workspace("A", owner)
	a.workspace("B", owner)
	a.join(ws, editor, auth.Editor)
	const value = "demo-private-value"
	has(t, owner.post("/w/1/variables/new", "name", "SECRET", "secret", "on", "value", value), 303)
	args := []string{"kind", "variable", "item", "1", "key", "demo-key"}
	has(t, owner.post("/w/1/reveal", args...), 404)
	hash := sha256.Sum256([]byte("demo-key"))
	a.Cfg.RevealHash = hash[:]
	has(t, editor.post("/w/1/reveal", args...), 403)
	has(t, owner.post("/w/1/variables/1/edit", "name", "SECRET", "rules", "*.example.org"), 422, "requires the reveal key")
	has(t, owner.post("/w/1/variables/1/edit", "name", "SECRET", "rules", "*.example.org", "key", "demo-key"), 303)
	has(t, owner.post("/w/2/reveal", args...), 404)
	has(t, owner.post("/w/1/reveal", "kind", "variable", "item", "1", "key", "wrong"), 403)
	w := owner.post("/w/1/reveal", args...)
	if w.Code != 200 || w.Body.String() != value || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code)
	}
	for range 10 {
		w = owner.post("/w/1/reveal", "kind", "variable", "item", "1", "key", "bad")
	}
	has(t, w, 429)
	newBox, _ := secret.New(bytes.Repeat([]byte{7}, 32))
	if err := a.DB.RotateKey(ctx, a.Repo.Box, newBox); err != nil {
		t.Fatal(err)
	}
	tx, err := a.DB.R.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	v, err := variables.Get(tx, newBox, ws, 1, true)
	if err != nil || v.Value != value {
		t.Fatal(err)
	}
}
func TestLegacyReveal(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", false)
	a.workspace("A", c)
	a.workspace("B", c)
	hash := sha256.Sum256([]byte("test-only-key"))
	a.Cfg.RevealHash = hash[:]
	has(t, c.post("/w/1/monitors/new", form("method", "POST", "body", "hidden-body", "hn", "X-Credential", "hv", "hidden-header", "hs", "")...), 303)
	const hook = "https://hooks.slack.com/services/hidden-hook"
	const token = "12345:abcdefghijklmnopqrstuvwxyz123456"
	has(t, c.post("/w/1/channels/new", "kind", "1", "name", "Ops", "url", hook), 303)
	has(t, c.post("/w/1/channels/new", "kind", "2", "name", "Bot", "token", token, "chat", "-12345"), 303)
	for _, p := range []string{"monitors/1", "channels/1", "channels/2"} {
		w := c.get("/w/1/" + p + "/edit")
		has(t, w, 200, "data-reveal")
		lacks(t, w, "hidden-body", hook, token)
		if p == "monitors/1" {
			has(t, w, 200, "hidden-header")
		}
	}
	for _, tc := range []struct{ kind, id, want string }{
		{"body", "1", "hidden-body"}, {"header", "1", "hidden-header"}, {"webhook", "1", hook}, {"token", "2", token},
	} {
		args := []string{"kind", tc.kind, "item", tc.id, "header", "X-Credential", "key", "test-only-key"}
		has(t, c.post("/w/2/reveal", args...), 404)
		if w := c.post("/w/1/reveal", args...); w.Code != 200 || w.Body.String() != tc.want {
			t.Errorf("failed to reveal %s, status %d", tc.kind, w.Code)
		}
	}
}

func TestChannelVariables(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", false)
	a.workspace("A", c)
	const hook = "https://hooks.slack.com/services/hidden"
	const token = "12345:abcdefghijklmnopqrstuvwxyz123456"
	has(t, c.post("/w/1/variables/new", "name", "HOOK", "value", hook, "secret", "on", "rules", "Slack"), 303)
	has(t, c.post("/w/1/variables/new", "name", "BOT", "value", token, "secret", "on"), 303)
	has(t, c.post("/w/1/variables/new", "name", "CHAT", "value", "-12345"), 303)
	has(t, c.post("/w/1/channels/new", "kind", "1", "url", "{{HOOK}}", "name", "Ops"), 303)
	has(t, c.post("/w/1/channels/new", "kind", "2", "token", "{{BOT}}", "chat", "{{CHAT}}", "name", "Bot"), 303)
	has(t, c.post("/w/1/variables/1/edit", "name", "SLACK_HOOK", "rules", "Slack"), 303)
	edit := c.get("/w/1/channels/1/edit")
	has(t, edit, 200, "{{SLACK_HOOK}}")
	lacks(t, edit, hook)
	n := 0
	a.send = func(r *http.Request) (*http.Response, error) {
		n++
		b, _ := io.ReadAll(r.Body)
		if n == 1 && r.URL.String() != hook || n == 2 && (!strings.Contains(r.URL.Path, token) || !bytes.Contains(b, []byte("-12345"))) {
			t.Fatal("unexpected channel request")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	}
	for _, id := range []string{"1", "2"} {
		has(t, c.post("/w/1/channels/"+id+"/test"), 303)
	}
	if n != 2 {
		t.Fatal(n)
	}
}
