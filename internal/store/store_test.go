package store

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"monitor/internal/check"
	"monitor/internal/secret"
)

func box(b byte) *secret.Box {
	x, _ := secret.New(bytes.Repeat([]byte{b}, 32))
	return x
}

func exec(t *testing.T, d *DB, q string, args ...any) {
	t.Helper()
	if _, err := d.W.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func fresh(t *testing.T) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "a b.db"), box(1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestOpenTwiceAndWrongKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	d, err := Open(path, box(1))
	if err != nil {
		t.Fatal(err)
	}
	exec(t, d, "INSERT INTO workspaces VALUES(1,'A',0)")
	d.Close()
	if _, err := Open(path, box(2)); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong key: got %v", err)
	}
	if d, err = Open(path, box(1)); err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var n, v int
	d.R.QueryRow("SELECT count(*) FROM workspaces").Scan(&n)
	d.R.QueryRow("PRAGMA user_version").Scan(&v)
	if n != 1 || v != version {
		t.Errorf("rows %d, version %d", n, v)
	}
	if _, err := d.R.Exec("DELETE FROM workspaces"); err == nil {
		t.Error("the read pool can write")
	}
}

const monitorSQL = "INSERT INTO monitors(id,workspace_id,name,url,method,every,timeout,expect,redirects,threshold,cert_days,created) VALUES(?,?,'m','https://x','GET',60,10,'200',5,3,14,0)"

func TestUpgradeFreshness(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	w, err := open(path, "", 1)
	if err != nil {
		t.Fatal(err)
	}
	old := &DB{W: w}
	defer old.Close()
	exec(t, old, schema)
	exec(t, old, "PRAGMA user_version=1")
	exec(t, old, "INSERT INTO meta VALUES('key_check',?)", box(1).Seal("meta", "key_check", []byte("ok")))
	exec(t, old, "INSERT INTO workspaces VALUES(1,'A',0)")
	for i, reason := range []string{"", "failure"} {
		exec(t, old, monitorSQL, i+1, 1)
		exec(t, old, "INSERT INTO dns VALUES(?,50,30,1,'','A 192.0.2.1',?)", i+1, reason)
		exec(t, old, "INSERT INTO certificates(monitor_id,seen,error) VALUES(?,60,?)", i+1, reason)
	}
	old.Close()
	if _, err := Open(path, box(2)); !errors.Is(err, ErrWrongKey) {
		t.Fatal(err)
	}
	d, err := Open(path, box(1))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var n int
	err = d.R.QueryRow(`SELECT count(*) FROM dns d JOIN certificates c USING(monitor_id)
		WHERE answer='A 192.0.2.1' AND ((monitor_id=1 AND succeeded=50 AND verified=60)
		OR (monitor_id=2 AND succeeded IS NULL AND verified IS NULL))`).Scan(&n)
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
}

func TestUpgradeFirstCheck(t *testing.T) {
	path := filepath.Join(t.TempDir(), "v2.db")
	w, err := open(path, "", 1)
	if err != nil {
		t.Fatal(err)
	}
	old := &DB{W: w}
	defer old.Close()
	exec(t, old, schema)
	exec(t, old, v2)
	exec(t, old, "PRAGMA user_version=2")
	exec(t, old, "INSERT INTO meta VALUES('key_check',?)", box(1).Seal("meta", "key_check", []byte("ok")))
	exec(t, old, "INSERT INTO workspaces VALUES(1,'A',0)")
	for i := 1; i <= 3; i++ {
		exec(t, old, monitorSQL, i, 1)
	}
	exec(t, old, "UPDATE monitors SET created=3601")
	exec(t, old, "INSERT INTO recent VALUES(1,1,?),(2,72,?)", check.Check{At: 3637}.Append(nil), check.Check{At: 72 * 3600}.Append(nil))
	exec(t, old, "INSERT INTO trend VALUES(1,1,0,1,0,NULL),(2,1,0,1,0,NULL)")
	old.Close()
	d, err := Open(path, box(1))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for id, want := range []int64{3637, 3601, -1} {
		var got int64
		err = d.R.QueryRow("SELECT coalesce(first_check,-1) FROM monitors WHERE id=? AND revision=1 AND request_body IS NULL", id+1).Scan(&got)
		if err != nil || got != want {
			t.Fatal(id+1, got, want, err)
		}
	}
}

func TestTenantForeignKey(t *testing.T) {
	d := fresh(t)
	exec(t, d, "INSERT INTO workspaces VALUES(1,'A',0),(2,'B',0)")
	exec(t, d, monitorSQL, 1, 1)
	exec(t, d, "INSERT INTO channels(id,workspace_id,kind,name) VALUES(1,1,1,'a'),(2,2,1,'b')")
	exec(t, d, "INSERT INTO monitor_channels VALUES(1,1,1)")
	for _, ws := range []int{1, 2} {
		if _, err := d.W.Exec("INSERT INTO monitor_channels VALUES(?,1,2)", ws); err == nil {
			t.Errorf("linked a channel of another workspace (as workspace %d)", ws)
		}
	}
}

func TestOneOpenOutage(t *testing.T) {
	d := fresh(t)
	exec(t, d, "INSERT INTO workspaces VALUES(1,'A',0)")
	exec(t, d, monitorSQL, 1, 1)
	const q = "INSERT INTO outages(monitor_id,started,fails,code) VALUES(1,5,1,503)"
	exec(t, d, q)
	if _, err := d.W.Exec(q); err == nil {
		t.Error("two open outages for one monitor")
	}
	exec(t, d, "UPDATE outages SET ended=6")
	exec(t, d, q)
}

func TestPragmas(t *testing.T) {
	d := fresh(t)
	for q, want := range map[string]string{"foreign_keys": "1", "journal_mode": "wal", "auto_vacuum": "2", "busy_timeout": "5000", "journal_size_limit": "4194304"} {
		var got string
		if err := d.W.QueryRow("PRAGMA " + q).Scan(&got); err != nil || got != want {
			t.Errorf("%s = %q (%v), want %s", q, got, err, want)
		}
	}
	// The image has no directory for temporary files.
	for name, c := range map[string]*sql.DB{"write": d.W, "read": d.R} {
		var got int
		if err := c.QueryRow("PRAGMA temp_store").Scan(&got); err != nil || got != 2 {
			t.Errorf("%s connection: temp_store = %d (%v), want 2 (memory)", name, got, err)
		}
	}
}
