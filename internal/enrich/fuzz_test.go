package enrich

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

type answer []byte

func (a answer) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(a))}, nil
}

// FuzzRegistry lets a domain registry answer with anything.
func FuzzRegistry(f *testing.F) {
	f.Add([]byte(`{"objectClassName":"domain","status":["active"],"events":[{"eventAction":"expiration","eventDate":"9999-12-31T23:59:59Z"}],"nameservers":[{"ldhName":"NS.X."}],"entities":[{"roles":["registrar"],"vcardArray":["vcard",[["fn",{},"text","Reg\n\u0000Inc"]]]}]}`))
	f.Add([]byte(`{"objectClassName":"domain","entities":[{"roles":["registrar"],"vcardArray":["vcard",[[],[1],["fn"],["fn",1,2,{}]]]}]}`))
	f.Add([]byte(strings.Repeat("[", 20000)))
	f.Fuzz(func(t *testing.T, b []byte) {
		e := &Enricher{Client: &http.Client{Transport: answer(b)}}
		d, err := e.query(context.Background(), "https://rdap.example", "example.com")
		if err != nil {
			return
		}
		for _, s := range append(append(d.Statuses, d.Nameservers...), d.Registrar) {
			if len(s) > 310 || strings.ContainsAny(s, "\r\n") {
				t.Errorf("unsafe text %q", s)
			}
		}
	})
}
