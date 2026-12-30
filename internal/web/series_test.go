package web

import (
	"encoding/json"
	"fmt"
	"html"
	"monitor/internal/check"
	"net/http/httptest"
	"regexp"
	"testing"
)

func packet(t *testing.T, w *httptest.ResponseRecorder) chartPacket {
	t.Helper()
	matches := regexp.MustCompile(`class="series" data-version="[^"]+">([^<]+)</span>`).FindStringSubmatch(w.Body.String())
	if len(matches) != 2 {
		t.Fatal("missing chart packet", w.Code)
	}
	var p chartPacket
	if err := json.Unmarshal([]byte(html.UnescapeString(matches[1])), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCheckSeriesAndDelta(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", false)
	ws := a.workspace("Shop", c)
	m := a.monitor(ws, "Shop", "https://shop.example.org/")
	path := "/w/1/monitors/1"
	for i := 0; i < 30; i++ {
		code := uint16(200)
		if i == 10 {
			code = check.Failed | 503
		}
		a.record(m, code)
	}
	w := c.get(path)
	has(t, w, 200, "every check", "Maximum response time", "24 hours")
	lacks(t, w, "foreignObject", "data-live=\"metrics\"")
	p := packet(t, w)
	if p.Span != 86400 || p.Step != 0 || len(p.Rows) != 30 || p.Rows[10][5] != int64(check.Failed|503) || p.Rows[10][4] != t0+600 {
		t.Fatal(p)
	}
	a.record(m, 201)
	req := httptest.NewRequest("GET", "https://m.example"+path, nil)
	req.Header.Set("X-Live", "-")
	req.Header.Set("X-Chart", fmt.Sprintf("%s:%d", p.Key, p.Rows[29][0]))
	delta := packet(t, c.do(req))
	if len(delta.Rows) != 3 || delta.Cut != p.Rows[29][0] || delta.Rows[2][5] != 201 {
		t.Fatal(delta)
	}
	for _, r := range []string{"1h", "6h", "24h"} {
		got := packet(t, c.get(path+"?r="+r))
		if len(got.Rows) != 31 || got.Step != 0 {
			t.Fatal(r, got)
		}
	}
	for r, step := range map[string]int64{"7d": 900, "30d": 3600, "90d": 10800} {
		for k, label := range metricNames {
			got := packet(t, c.get(path+"?r="+r+"&metric="+k))
			if got.Step != step || got.Label != label || got.Rows[0][3] != 1 {
				t.Fatal(r, k, got)
			}
		}
	}
	url := fmt.Sprintf("%s?samples=1&from=%d&to=%d", path, t0+540, t0+660)
	var rows []chartRow
	w = c.get(url)
	if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil || len(rows) != 3 || rows[1][5] != int64(check.Failed|503) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(rows, err)
	}
	has(t, c.get(path+"?samples=1&from=bad"), 400)
	other := a.user("other", false)
	a.workspace("Other", other)
	has(t, other.get(fmt.Sprintf("/w/2/monitors/1?samples=1&from=%d&to=%d", t0, t0+600)), 404)
}

func TestLegacyP95NotShownAsMedian(t *testing.T) {
	a := newApp(t)
	c := a.user("owner", false)
	ws := a.workspace("Shop", c)
	a.monitor(ws, "Shop", "https://shop.example.org/")
	a.exec("INSERT INTO trend VALUES(1,1,?,120,0,?)", t0-7200, check.PackPhases([6]uint16{888}))
	path := "/w/1/monitors/1?r=7d"
	w := c.get(path)
	has(t, w, 200, "Older periods")
	if row := packet(t, w).Rows[0]; row[2] != -120 || row[6] != 888 {
		t.Fatal(row)
	}
	if row := packet(t, c.get(path+"&metric=p50")).Rows[0]; row[4] != 0 || row[6] != 0 {
		t.Fatal(row)
	}
}
