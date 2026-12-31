// Package config reads settings from environment variables.
package config

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	DNSCacheTTL     time.Duration
	Debug           bool
	ProxyAuth       bool
	PublicDNS       bool
	URL             *url.URL // address people open, from MONITOR_HOST
	Listen, DB      string
	Key             []byte
	RevealHash      []byte
	AllowCIDRs      []netip.Prefix // internal ranges that may be monitored
	UseForwardedFor bool
	OIDC            *OIDC // nil when single sign-on is off
}

type OIDC struct {
	Issuer, ClientID, ClientSecret, Name string
	Subjects, Emails, Domains, Groups    []string
}

// Local reports whether the app is served without HTTPS on this machine.
func (c Config) Local() bool { return c.URL.Scheme == "http" }

// IsLoopback reports whether host names this machine.
func IsLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

func Load(getenv func(string) string) (Config, error) {
	c := Config{Listen: or(getenv("MONITOR_LISTEN"), ":8080"), DB: or(getenv("MONITOR_DB"), "/data/monitor.db")}

	host := strings.ToLower(getenv("MONITOR_HOST"))
	if host == "" {
		return c, errors.New("MONITOR_HOST is not set. Use your domain name, such as monitor.example.com")
	}
	u, err := url.Parse("https://" + host)
	if err != nil || u.Host != host || u.Hostname() == "" || strings.ContainsAny(host, ",*") {
		return c, fmt.Errorf("MONITOR_HOST %q must be only a domain name, such as monitor.example.com, without https:// or a path", host)
	}
	if IsLoopback(u.Hostname()) {
		u.Scheme = "http"
	}
	c.URL = u
	c.DNSCacheTTL, err = time.ParseDuration(or(getenv("MONITOR_DNS_CACHE_TTL"), "5m"))
	if err != nil || c.DNSCacheTTL < 0 || (c.DNSCacheTTL > 0 && c.DNSCacheTTL < time.Second) {
		return c, errors.New("MONITOR_DNS_CACHE_TTL must be 0 or a duration of at least 1s, such as 5m")
	}
	c.Debug, err = strconv.ParseBool(or(getenv("MONITOR_DEBUG"), "false"))
	if err != nil {
		return c, errors.New("MONITOR_DEBUG must be true or false")
	}

	if c.Key, err = ReadKey(getenv, "MONITOR_KEY"); err != nil {
		return c, err
	}
	verifier, err := value(getenv, "MONITOR_REVEAL_KEY_HASH")
	if err != nil {
		return c, err
	}
	if verifier != "" {
		c.RevealHash, err = hex.DecodeString(verifier)
		own := sha256.Sum256([]byte(base64.StdEncoding.EncodeToString(c.Key)))
		empty := sha256.Sum256(nil)
		if err != nil || len(c.RevealHash) != sha256.Size || strings.EqualFold(verifier, hex.EncodeToString(empty[:])) || strings.EqualFold(verifier, hex.EncodeToString(own[:])) {
			return c, errors.New("MONITOR_REVEAL_KEY_HASH must be the SHA-256 hex digest of a separate random key")
		}
	}
	if c.AllowCIDRs, err = ranges(getenv, "MONITOR_ALLOW_CIDRS"); err != nil {
		return c, err
	}
	switch getenv("MONITOR_DNS") {
	case "", "auto":
		c.PublicDNS = len(c.AllowCIDRs) == 0
	case "public":
		c.PublicDNS = true
	case "system":
	default:
		return c, errors.New("MONITOR_DNS must be auto, public or system")
	}
	c.UseForwardedFor, err = strconv.ParseBool(or(getenv("MONITOR_USE_FORWARDED_FOR"), "false"))
	if err != nil {
		return c, errors.New("MONITOR_USE_FORWARDED_FOR must be true or false")
	}
	c.ProxyAuth, err = strconv.ParseBool(or(getenv("MONITOR_PROXY_AUTH"), "false"))
	if err != nil {
		return c, errors.New("MONITOR_PROXY_AUTH must be true or false")
	}

	if issuer := getenv("MONITOR_OIDC_ISSUER"); issuer != "" {
		iu, err := url.Parse(issuer)
		if err != nil || iu.Host == "" || (iu.Scheme != "https" && !IsLoopback(iu.Hostname())) {
			return c, errors.New("MONITOR_OIDC_ISSUER must be an https:// address")
		}
		secret, err := value(getenv, "MONITOR_OIDC_CLIENT_SECRET")
		if err != nil {
			return c, err
		}
		o := &OIDC{
			Issuer: issuer, ClientID: getenv("MONITOR_OIDC_CLIENT_ID"), ClientSecret: secret,
			Name:     or(getenv("MONITOR_OIDC_NAME"), "Single sign-on"),
			Subjects: list(getenv("MONITOR_OIDC_ALLOW_SUBJECTS")), Emails: list(getenv("MONITOR_OIDC_ALLOW_EMAILS")),
			Domains: list(getenv("MONITOR_OIDC_ALLOW_DOMAINS")), Groups: list(getenv("MONITOR_OIDC_ALLOW_GROUPS")),
		}
		if o.ClientID == "" {
			return c, errors.New("MONITOR_OIDC_CLIENT_ID is not set")
		}
		c.OIDC = o
	}
	return c, nil
}

func ranges(getenv func(string) string, name string) (out []netip.Prefix, err error) {
	for _, s := range list(getenv(name)) {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a network range such as 10.0.0.0/8", name, s)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// Restricted reports whether any allowlist is set.
func (o OIDC) Restricted() bool {
	return len(o.Subjects)+len(o.Emails)+len(o.Domains)+len(o.Groups) > 0
}

// ReadKey reads a 32-byte key from NAME or from the file named by NAME_FILE.
func ReadKey(getenv func(string) string, name string) ([]byte, error) {
	s, err := value(getenv, name)
	if err != nil {
		return nil, err
	}
	if s == "" {
		return nil, fmt.Errorf("%s or %s_FILE is not set. Create a key with: openssl rand -base64 32", name, name)
	}
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(k) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes in base64. Create one with: openssl rand -base64 32", name)
	}
	return k, nil
}

func value(getenv func(string) string, name string) (string, error) {
	v, file := getenv(name), getenv(name+"_FILE")
	if v != "" && file != "" {
		return "", fmt.Errorf("set either %s or %s_FILE, not both", name, name)
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("%s_FILE: %w", name, err)
		}
		v = string(b)
	}
	return strings.TrimSpace(v), nil
}

func or(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func list(s string) (out []string) {
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
