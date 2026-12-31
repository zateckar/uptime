package variables

import (
	"net/url"
	"testing"
)

func TestDestinations(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://id.example.com/realms/standard/.well-known/openid-configuration": true,
		"https://a.b.EXAMPLE.com:443/x/realms/standard/.well-known":               true,
		"https://example.com/realms/standard/.well-known":                         false,
		"https://fooexample.com/realms/standard/.well-known":                      false,
		"https://id.example.com.evil.test/realms/standard/.well-known":            false,
		"http://id.example.com/realms/standard/.well-known":                       false,
		"https://id.example.com:8443/realms/standard/.well-known":                 false,
		"https://id.example.com/other?next=/realms/standard/.well-known":          false,
		"https://id.example.com/realms/standard/.well-known/%2e%2e":               false,
		"https://id.example.com/realms/standard/.well-known/%252e%252e":           false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := Allowed("*.example.com\n*realms/standard/.well-known*", u); got != want {
			t.Errorf("%s got %v", raw, got)
		}
	}
}

func TestSubstring(t *testing.T) {
	u, _ := url.Parse("https://id.example.com/realms/standard?client=demo")
	for _, rule := range []string{"realms", "/realm", "ple.com/real", "client=de", "contains:example.com", "https://id.example.com/realms"} {
		if !Allowed(newRules(rule), u) {
			t.Error(rule)
		}
	}
	if Allowed("realms", u) {
		t.Fatal("existing hostname widened")
	}
	if Allowed(newRules("other"), u) {
		t.Fatal("unmatched fragment")
	}
	u.Scheme = "http"
	if Allowed(newRules("realms"), u) {
		t.Fatal("insecure destination")
	}
}
