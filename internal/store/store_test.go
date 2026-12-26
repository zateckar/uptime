package store

import (
	"bytes"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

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
	if n != 1 || v != 1 {
		t.Errorf("rows %d, version %d", n, v)
	}
	if _, err := d.R.Exec("DELETE FROM workspaces"); err == nil {
		t.Error("the read pool can write")
	}
}

const monitorSQL = "INSERT INTO monitors(id,workspace_id,name,url,method,every,timeout,expect,redirects,threshold,cert_days,created) VALUES(?,?,'m','https://x','GET',60,10,'200',5,3,14,0)"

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
