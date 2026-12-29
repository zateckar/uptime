package probe

import (
	"context"
	"io"
	"net"
	"net/netip"
	"testing"

	"monitor/internal/check"
)

// FuzzResponse lets a monitored server answer with anything.
func FuzzResponse(f *testing.F) {
	for _, s := range []string{
		"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", "HTTP/1.1 999 X\r\n\r\n", "HTTP/1.1 000 X\r\n\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n", "HTTP/1.1 302 X\r\nLocation: http://127.0.0.1/\r\n\r\n",
		"HTTP/1.1 302 X\r\nLocation: http://[::ffff:127.0.0.1]:99999/\r\n\r\n", "HTTP/1.1 302 X\r\nLocation: http://[::dfff:127.0.0.1]:99999/\r\n\r\n",
		"HTTP/1.1 302 X\r\nLocation: file:///etc/passwd\r\n\r\n", "HTTP/1.1 302 X\r\nLocation: //a@b\\c/%zz\r\n\r\n",
		"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 101 Switching\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n\x1f\x8b\x08", "\x00\xff", "PRI * HTTP/2.0\r\n\r\n",
	} {
		f.Add([]byte(s))
	}
	public := netip.MustParseAddr("93.184.215.14")
	f.Fuzz(func(t *testing.T, reply []byte) {
		p := &Prober{
			Lookup: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{public}, nil },
			Dial: func(_ context.Context, _, addr string) (net.Conn, error) {
				if a, err := netip.ParseAddrPort(addr); err != nil || !(Policy{}).Permit(a.Addr()) {
					t.Errorf("connected to %s", addr)
				}
				c, s := net.Pipe()
				go io.Copy(io.Discard, s)
				go func() { s.Write(reply); s.Close() }()
				return c, nil
			},
		}
		m := mon("http://shop.example.com/")
		m.Redirects = 3
		r := p.Do(context.Background(), m)
		if r.Code == check.CodeTimeout|check.Failed {
			t.Skip()
		}
		if check.Reason(r.Code) == "" {
			t.Errorf("no reason for code %d", r.Code)
		}
	})
}
