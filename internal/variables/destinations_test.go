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
