package config

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

var key = base64.StdEncoding.EncodeToString(make([]byte, 32))

func TestLoadRejects(t *testing.T) {
	file := filepath.Join(t.TempDir(), "k")
	os.WriteFile(file, []byte(key), 0o600)
	for name, tc := range map[string]struct {
		get  func(string) string
		want string
	}{
		"no url":     {env("MONITOR_KEY", key), "MONITOR_URL"},
		"plain http": {env("MONITOR_URL", "http://monitor.example.com", "MONITOR_KEY", key), "MONITOR_URL"},
		"path":       {env("MONITOR_URL", "https://example.com/monitor", "MONITOR_KEY", key), "MONITOR_URL"},
		"no key":     {env("MONITOR_URL", "https://m.example.com"), "MONITOR_KEY"},
		"both keys":  {env("MONITOR_URL", "https://m.example.com", "MONITOR_KEY", key, "MONITOR_KEY_FILE", file), "MONITOR_KEY"},
		"short key":  {env("MONITOR_URL", "https://m.example.com", "MONITOR_KEY", base64.StdEncoding.EncodeToString(make([]byte, 31))), "MONITOR_KEY"},
		"bad cidr":   {env("MONITOR_URL", "https://m.example.com", "MONITOR_KEY", key, "MONITOR_ALLOW_CIDRS", "10.0.0.0"), "MONITOR_ALLOW_CIDRS"},
		"bad proxy":  {env("MONITOR_URL", "https://m.example.com", "MONITOR_KEY", key, "MONITOR_TRUSTED_PROXIES", "proxy"), "MONITOR_TRUSTED_PROXIES"},
		"http oidc":  {env("MONITOR_URL", "https://m.example.com", "MONITOR_KEY", key, "MONITOR_OIDC_ISSUER", "http://idp.example.com"), "MONITOR_OIDC_ISSUER"},
	} {
		if _, err := Load(tc.get); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error naming %s", name, err, tc.want)
		}
	}
}

func TestLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "k")
	os.WriteFile(file, []byte(key+"\n"), 0o600)
	c, err := Load(env("MONITOR_URL", "http://localhost:8080/", "MONITOR_KEY_FILE", file, "MONITOR_ALLOW_CIDRS", "10.0.0.0/8, 192.168.1.0/24",
		"MONITOR_OIDC_ISSUER", "https://idp.example.com", "MONITOR_OIDC_CLIENT_ID", "x", "MONITOR_OIDC_ALLOW_DOMAINS", "example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Local() || c.Listen != ":8080" || c.DB != "/data/monitor.db" || len(c.AllowCIDRs) != 2 || c.OIDC.Domains[0] != "example.com" {
		t.Errorf("unexpected config: %+v", c)
	}
}
