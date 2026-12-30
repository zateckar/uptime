package probe

import (
	"context"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// Serve real DNS packets on loopback. A nil record is NODATA, and a
// non-nil zero-length slice simulates a dropped query.
func testResolver(t *testing.T, a, aaaa []byte) (string, *atomic.Int32) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	count := new(atomic.Int32)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			i := 12
			for i < n && buf[i] != 0 {
				i += int(buf[i]) + 1
			}
			if i+5 > n {
				continue
			}
			typ := binary.BigEndian.Uint16(buf[i+1:])
			data := a
			if typ == 28 {
				count.Add(1)
				data = aaaa
			}
			if data != nil && len(data) == 0 {
				continue
			}
			reply := append([]byte{buf[0], buf[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, buf[12:i+5]...)
			if data != nil {
				reply[7] = 1
				reply = append(reply, 0xc0, 12, 0, byte(typ), 0, 1, 0, 0, 0, 30, 0, byte(len(data)))
				reply = append(reply, data...)
			}
			pc.WriteTo(reply, from)
		}
	}()
	return pc.LocalAddr().String(), count
}

func TestDNSFamilies(t *testing.T) {
	v4 := []byte{1, 2, 3, 4}
	v6 := net.ParseIP("2606:4700:4700::1111").To16()
	for _, tc := range []struct {
		name     string
		a, aaaa  []byte
		want     int
		suppress bool
	}{
		{"negative", v4, nil, 1, true}, {"silent", v4, []byte{}, 1, true}, {"dual", v4, v6, 2, false}, {"v6only", nil, v6, 1, false}, {"neither", nil, nil, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, count := testResolver(t, tc.a, tc.aaaa)
			p := Prober{dnsDial: func(c context.Context, n, s string) (net.Conn, error) { return (&net.Dialer{}).DialContext(c, n, addr) }}
			c, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			var res Result
			for _, host := range []string{"Site.example.", "site.example."} {
				ips := p.lookup(c, host, &res)
				if len(ips) != tc.want || (res.SkipAAAA != "") != tc.suppress || c.Err() != nil {
					t.Fatalf("got %v, state %q, err %v", ips, res.SkipAAAA, c.Err())
				}
			}
			if tc.suppress {
				if count.Load() != 1 {
					t.Fatalf("got %d AAAA requests", count.Load())
				}
				p.lookup(c, "other.example.", &res)
				if count.Load() != 2 {
					t.Fatal("different host was skipped")
				}
			} else if count.Load() != 2 {
				t.Fatalf("got %d AAAA requests", count.Load())
			}
		})
	}
}

func TestDNSRouting(t *testing.T) {
	dead, _ := testResolver(t, []byte{}, nil)
	live, _ := testResolver(t, []byte{1, 2, 3, 4}, nil)
	slow, _ := testResolver(t, []byte{4, 3, 2, 1}, nil)
	var blocked atomic.Bool
	started := make(chan struct{}, 1)
	var primary, secondary, system atomic.Int32
	p := Prober{PublicDNS: true, dnsDial: func(c context.Context, n, s string) (net.Conn, error) {
		addr := live
		switch s {
		case "1.1.1.1:53":
			primary.Add(1)
			if blocked.Load() {
				addr = dead
			} else {
				select {
				case started <- struct{}{}:
				default:
				}
				select {
				case <-c.Done():
					return nil, c.Err()
				case <-time.After(159 * time.Millisecond):
					addr = slow
				}
			}
		case "8.8.8.8:53":
			secondary.Add(1)
			if blocked.Load() {
				addr = dead
			} else {
				select {
				case <-started:
				case <-c.Done():
					return nil, c.Err()
				}
			}
		default:
			system.Add(1)
		}
		return (&net.Dialer{}).DialContext(c, n, addr)
	}}
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	result := Result{SkipAAAA: "site.example\n"}
	if ips := p.lookup(c, "site.example", &result); len(ips) != 1 || ips[0].String() != "1.2.3.4" || primary.Load() == 0 || secondary.Load() == 0 || system.Load() != 0 {
		t.Fatalf("race %v %d %d %d", ips, primary.Load(), secondary.Load(), system.Load())
	}
	t.Logf("lookup with 159 ms primary and loopback secondary: %v", time.Since(start))
	blocked.Store(true)
	if ips := p.lookup(c, "other.example.", &Result{}); len(ips) != 1 || system.Load() == 0 || p.retryDNS[0].Load() == 0 || p.retryDNS[1].Load() == 0 {
		t.Fatal("missing fallback or cooldown when both public resolvers time out")
	}
	primary.Store(0)
	system.Store(0)
	secondary.Store(0)
	if ips := p.lookup(c, "other.example.", &Result{}); len(ips) != 1 || primary.Load() != 0 || secondary.Load() != 0 || system.Load() == 0 {
		t.Fatal("system fallback failed")
	}
	system.Store(0)
	p.retryDNS[0].Store(0)
	p.retryDNS[1].Store(0)
	if ips := p.lookup(c, "site.internal.", &Result{}); len(ips) != 1 || primary.Load() != 0 || secondary.Load() != 0 || system.Load() == 0 {
		t.Fatal("private lookup misrouted")
	}
}
