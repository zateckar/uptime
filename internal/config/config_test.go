package config

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(kv ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return func(k string) string { return m[k] }
}

var key = base64.StdEncoding.EncodeToString(make([]byte, 32))

func TestProxyAuth(t *testing.T) {
	for _, flag := range []string{"", "false", "true", "invalid"} {
		c, err := Load(env("MONITOR_HOST", "m.example", "MONITOR_KEY", key, "MONITOR_PROXY_AUTH", flag))
		if (err != nil) != (flag == "invalid") || err == nil && (c.ProxyAuth != (flag == "true") || c.UseForwardedFor) {
			t.Errorf("flag %q: enabled=%v err=%v", flag, c.ProxyAuth, err)
		}
	}
}

func TestRevealVerifier(t *testing.T) {
	for _, raw := range []string{"", key, "separate-key"} {
		digest := fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
		c, err := Load(env("MONITOR_HOST", "m.example", "MONITOR_KEY", key, "MONITOR_REVEAL_KEY_HASH", digest))
		if (err == nil) != (raw == "separate-key") || err == nil && len(c.RevealHash) != 32 {
			t.Fatal("unexpected reveal hash validation", err)
		}
	}
}

func TestLoadRejects(t *testing.T) {
	file := filepath.Join(t.TempDir(), "k")
	os.WriteFile(file, []byte(key), 0o600)
	for name, tc := range map[string]struct {
		get  func(string) string
		want string
	}{
		"no host":            {env("MONITOR_KEY", key), "MONITOR_HOST"},
		"scheme":             {env("MONITOR_HOST", "https://monitor.example.com", "MONITOR_KEY", key), "MONITOR_HOST"},
		"path":               {env("MONITOR_HOST", "example.com/monitor", "MONITOR_KEY", key), "MONITOR_HOST"},
		"two hosts":          {env("MONITOR_HOST", "a.example.com,b.example.com", "MONITOR_KEY", key), "MONITOR_HOST"},
		"user":               {env("MONITOR_HOST", "me@example.com", "MONITOR_KEY", key), "MONITOR_HOST"},
		"only port":          {env("MONITOR_HOST", ":8080", "MONITOR_KEY", key), "MONITOR_HOST"},
		"no key":             {env("MONITOR_HOST", "m.example.com"), "MONITOR_KEY"},
		"both keys":          {env("MONITOR_HOST", "m.example.com", "MONITOR_KEY", key, "MONITOR_KEY_FILE", file), "MONITOR_KEY"},
		"short key":          {env("MONITOR_HOST", "m.example.com", "MONITOR_KEY", base64.StdEncoding.EncodeToString(make([]byte, 31))), "MONITOR_KEY"},
		"bad dns":            {env("MONITOR_HOST", "m.example.com", "MONITOR_KEY", key, "MONITOR_DNS", "unknown"), "MONITOR_DNS"},
		"bad cidr":           {env("MONITOR_HOST", "m.example.com", "MONITOR_KEY", key, "MONITOR_ALLOW_CIDRS", "10.0.0.0"), "MONITOR_ALLOW_CIDRS"},
		"bad forwarded flag": {env("MONITOR_HOST", "m.example.com", "MONITOR_KEY", key, "MONITOR_USE_FORWARDED_FOR", "proxy"), "MONITOR_USE_FORWARDED_FOR"},
		"http oidc":          {env("MONITOR_HOST", "m.example.com", "MONITOR_KEY", key, "MONITOR_OIDC_ISSUER", "http://idp.example.com"), "MONITOR_OIDC_ISSUER"},
	} {
		if _, err := Load(tc.get); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error naming %s", name, err, tc.want)
		}
	}
}

func TestLoad(t *testing.T) {
	file := filepath.Join(t.TempDir(), "k")
	os.WriteFile(file, []byte(key+"\n"), 0o600)
	c, err := Load(env("MONITOR_HOST", "localhost:8080", "MONITOR_KEY_FILE", file, "MONITOR_ALLOW_CIDRS", "10.0.0.0/8, 192.168.1.0/24",
		"MONITOR_OIDC_ISSUER", "https://idp.example.com", "MONITOR_OIDC_CLIENT_ID", "x", "MONITOR_OIDC_ALLOW_DOMAINS", "example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Local() || c.Listen != ":8080" || c.DB != "/data/monitor.db" || len(c.AllowCIDRs) != 2 || c.OIDC.Domains[0] != "example.com" {
		t.Errorf("unexpected config: %+v", c)
	}
}

func TestResolverMode(t *testing.T) {
	for _, tc := range []struct {
		mode, cidrs string
		public      bool
	}{
		{"", "", true}, {"auto", "10.0.0.0/8", false}, {"public", "10.0.0.0/8", true}, {"system", "", false},
	} {
		c, err := Load(env("MONITOR_KEY", key, "MONITOR_HOST", "m.example.com", "MONITOR_DNS", tc.mode, "MONITOR_ALLOW_CIDRS", tc.cidrs))
		if err != nil || c.PublicDNS != tc.public {
			t.Errorf("%v: public=%v err=%v", tc, c.PublicDNS, err)
		}
	}
}

func TestDNSCacheTTL(t *testing.T) {
	for input, want := range map[string]time.Duration{"": 5 * time.Minute, "0": 0, "45s": 45 * time.Second, "12m": 12 * time.Minute, "-1s": -1, "100ms": -1, "bad": -1} {
		cfg, err := Load(env("MONITOR_KEY", key, "MONITOR_HOST", "m.example.com", "MONITOR_DNS_CACHE_TTL", input))
		if (err != nil) != (want < 0) || err == nil && cfg.DNSCacheTTL != want {
			t.Errorf("%q: %v %v", input, cfg.DNSCacheTTL, err)
		}
	}
}

func TestDebugMode(t *testing.T) {
	for _, mode := range []string{"", "true", "false", "invalid"} {
		cfg, err := Load(env("MONITOR_KEY", key, "MONITOR_HOST", "m.example.com", "MONITOR_DEBUG", mode))
		if (err != nil) != (mode == "invalid") || cfg.Debug != (mode == "true") {
			t.Errorf("mode %q: debug=%v err=%v", mode, cfg.Debug, err)
		}
	}
}

func TestHost(t *testing.T) {
	for host, want := range map[string]string{
		"monitor.example.com": "https://monitor.example.com",
		"Monitor.Example.com": "https://monitor.example.com",
		"m.example.com:8443":  "https://m.example.com:8443",
		"localhost.evil.com":  "https://localhost.evil.com",
		"localhost:8080":      "http://localhost:8080",
		"127.0.0.1:8080":      "http://127.0.0.1:8080",
		"[::1]:8080":          "http://[::1]:8080",
	} {
		c, err := Load(env("MONITOR_HOST", host, "MONITOR_KEY", key))
		if err != nil || c.URL.String() != want {
			t.Errorf("%s: got %v, %v, want %s", host, c.URL, err, want)
		}
	}
}
