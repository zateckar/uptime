package check

import (
	"testing"
	"time"
)

func TestPackRoundTrip(t *testing.T) {
	const hour = 500_000
	in := []Check{
		{At: hour*3600 + 7, Phases: [6]uint32{1, 2, 3, 4, 5, 6}, Code: 200},
		{At: hour*3600 + 3599, Phases: [6]uint32{65535, 0, 0, 65535, 0, 9}, Code: Failed | 503},
	}
	var b []byte
	for _, c := range in {
		b = c.Append(b)
	}
	if len(b) != 2*Size {
		t.Fatalf("size %d, want %d", len(b), 2*Size)
	}
	out := Decode(hour, b)
	if len(out) != 2 || out[0] != in[0] || out[1] != in[1] {
		t.Errorf("got %+v", out)
	}
	if out[1].OK() || Reason(out[1].Code) != "Status 503" {
		t.Error("the failed status was lost")
	}
}

func TestMixedPhaseWidths(t *testing.T) {
	short := Check{At: 1, Phases: [6]uint32{65535}, Code: 200}
	long := Check{At: 2, Phases: [6]uint32{1, 2, 65536, 86399000, 4, 5}, Code: Failed | CodeTimeout}
	b := short.Append(long.Append(short.Append(nil)))
	if len(b) != 2*Size+wideSize {
		t.Fatal(len(b))
	}
	b = append(b, long.Append(nil)[:20]...)
	if got := Decode(0, b); len(got) != 3 || got[0] != short || got[1] != long || got[2] != short {
		t.Fatal(got)
	}
	if got := Tail(0, b, 2); len(got) != 2 || got[0] != long || got[1] != short {
		t.Fatal(got)
	}
}

func TestP95(t *testing.T) {
	var cs []Check
	for i := 100; i >= 1; i-- {
		cs = append(cs, Check{Phases: [6]uint32{0, 0, 0, uint32(i - 1), 1, 0}, Code: 200})
	}
	cs = append(cs, Check{Phases: [6]uint32{0, 0, 0, 9999, 0, 0}, Code: Failed | CodeTimeout})
	if p, ok := P95(cs); !ok || Sum(p) != 95 {
		t.Errorf("p95 = %d", Sum(p))
	}
	if p, ok := P95(cs[:1]); !ok || Sum(p) != 100 {
		t.Errorf("single check: %d", Sum(p))
	}
	if _, ok := P95(cs[100:]); ok {
		t.Error("a percentile without passing checks")
	}
}

func TestMs(t *testing.T) {
	for d, want := range map[time.Duration]uint32{-time.Second: 0, 1499 * time.Microsecond: 1, 2 * time.Minute: 120000} {
		if got := Ms(d); got != want {
			t.Errorf("Ms(%v) = %d, want %d", d, got, want)
		}
	}
}
