package engine

import (
	"database/sql"
	"monitor/internal/check"
	"testing"
)

func TestRollupRetainsRealSamples(t *testing.T) {
	f := setup(t)
	// Representatives are deliberately in the third hour of a three-hour period.
	err := f.DB.Tx(ctx, func(tx *sql.Tx) error {
		for i := 1; i <= 21; i++ {
			c := check.Check{At: t0 + 7200 + int64(i*60), Code: uint16(200 + i), Phases: [6]uint16{uint16(i), 10, 20, 30}}
			if i == 21 {
				c.Code = check.Failed | 503
			}
			if err := f.Trends.Append(ctx, tx, 1, c); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, age := range []int64{10500, 8 * 86400} {
		now := int64(t0) + age
		if age > 86400 {
			if err := f.Trends.Roll(ctx, now); err != nil {
				t.Fatal(err)
			}
			if f.count("recent") != 0 {
				t.Fatal("expected expired raw samples")
			}
		}
		for _, r := range Ranges[2:4] {
			bs, err := f.Trends.Buckets(ctx, 1, r, now)
			if err != nil {
				t.Fatal(err)
			}
			seen := 0
			for _, b := range bs {
				if b.N == 0 {
					continue
				}
				seen++
				if b.N != 21 || b.Failed != 1 || b.Samples == nil {
					t.Fatalf("%s %+v", r.Name, b)
				}
				for j, want := range []int{10, 19, 20} {
					c := b.Samples[j]
					if c.At != t0+7200+int64(60*want) || int(c.Code) != 200+want || int(c.Phases[0]) != want {
						t.Fatalf("%s sample %d %+v", r.Name, j, c)
					}
				}
			}
			if seen != 1 {
				t.Fatal(seen)
			}
		}
	}
}

func TestLegacyAndNewIntervalsNeverOverlap(t *testing.T) {
	f := setup(t)
	// An old period has only partial raw coverage. The next is fully recoverable.
	fill(f, t0+3600, t0+4*3600, 60)
	for i := 0; i < 2; i++ {
		f.exec("INSERT INTO trend VALUES(1,1,?,120,0,?)", t0+i*7200, check.PackPhases([6]uint16{123}))
	}
	bs, err := f.Trends.Buckets(ctx, 1, Ranges[1], t0+5*3600)
	if err != nil {
		t.Fatal(err)
	}
	legacy, fine, n := 0, 0, 0
	var end int64
	for _, b := range bs {
		if b.Start < end {
			t.Fatal("overlapping history")
		}
		end = b.End
		n += b.N
		if b.Legacy {
			legacy++
			if b.Samples != nil || b.P95 == nil || b.P95[0] != 123 {
				t.Fatal(b)
			}
		} else if b.N > 0 {
			fine++
		}
	}
	if legacy != 1 || fine != 8 || n != 240 {
		t.Fatal(legacy, fine, n)
	}
}
