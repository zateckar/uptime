// Package store opens the SQLite database.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"

	"github.com/mattn/go-sqlite3"

	"monitor/internal/check"
	"monitor/internal/secret"
)

//go:embed schema.sql
var schema string

//go:embed v2.sql
var v2 string

const version = 8

var ErrWrongKey = errors.New("the encryption key does not match this database. Use the key it was created with")

// The image has no directory for temporary files, so SQLite keeps them in memory.
func init() {
	sql.Register("monitor", &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
		_, err := c.Exec("PRAGMA temp_store=MEMORY", nil)
		return err
	}})
}

// DB has one connection for writing and a pool for reading.
type DB struct{ R, W *sql.DB }

func open(path, extra string, conns int) (*sql.DB, error) {
	p := filepath.ToSlash(path)
	dsn := "file:" + (&url.URL{Path: p}).EscapedPath() + "?_foreign_keys=1&_busy_timeout=5000&_synchronous=NORMAL" + extra
	db, err := sql.Open("monitor", dsn)
	if err == nil {
		db.SetMaxOpenConns(conns)
		db.SetMaxIdleConns(conns)
	}
	return db, err
}

// Open opens or creates the database and checks that box holds its key.
func Open(path string, box *secret.Box) (*DB, error) {
	w, err := open(path, "&_txlock=immediate&_auto_vacuum=incremental&_journal_mode=WAL", 1)
	if err != nil {
		return nil, err
	}
	d := &DB{W: w}
	if err := d.init(box); err != nil {
		w.Close()
		return nil, err
	}
	if d.R, err = open(path, "&mode=ro&_stmt_cache_size=64", 8); err != nil {
		w.Close()
		return nil, err
	}
	return d, nil
}

func (d *DB) init(box *secret.Box) error {
	if _, err := d.W.Exec("PRAGMA journal_size_limit=4194304"); err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	return d.Tx(context.Background(), func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
			return err
		}
		switch {
		case v > version:
			return fmt.Errorf("the database was created by a newer version of this app (%d, this app supports %d)", v, version)
		case v == 0:
			if _, err := tx.Exec(schema); err != nil {
				return fmt.Errorf("create schema: %w", err)
			}
			if _, err := tx.Exec("INSERT INTO meta VALUES('key_check', ?)", box.Seal("meta", "key_check", []byte("ok"))); err != nil {
				return err
			}
		}
		var sealed []byte
		if err := tx.QueryRow("SELECT v FROM meta WHERE k='key_check'").Scan(&sealed); err != nil {
			return err
		}
		if _, err := box.Open("meta", "key_check", sealed); err != nil {
			return ErrWrongKey
		}
		if v < 2 {
			if _, err := tx.Exec(v2); err != nil {
				return fmt.Errorf("upgrade to schema 2: %w", err)
			}
		}
		if v < 3 {
			if err := addFirstCheck(tx); err != nil {
				return fmt.Errorf("upgrade to schema 3: %w", err)
			}
		}
		if v < 4 {
			if _, err := tx.Exec("ALTER TABLE monitors ADD COLUMN request_body BLOB"); err != nil {
				return fmt.Errorf("upgrade to schema 4: %w", err)
			}
		}
		if v < 5 {
			if _, err := tx.Exec("ALTER TABLE monitors ADD COLUMN revision INTEGER NOT NULL DEFAULT 1; PRAGMA user_version=5"); err != nil {
				return fmt.Errorf("upgrade to schema 5: %w", err)
			}
		}
		if v < 6 {
			if _, err := tx.Exec("ALTER TABLE monitors ADD COLUMN skip_aaaa TEXT NOT NULL DEFAULT ''; PRAGMA user_version=6"); err != nil {
				return fmt.Errorf("upgrade to schema 6: %w", err)
			}
		}
		// Older readers assume fixed-width checks and would misread long phases.
		if v < 7 {
			if _, err := tx.Exec("PRAGMA user_version=7"); err != nil {
				return err
			}
		}
		if v < 8 {
			_, err := tx.Exec(`CREATE TABLE variables(
				id INTEGER PRIMARY KEY AUTOINCREMENT, workspace_id INT NOT NULL REFERENCES workspaces ON DELETE CASCADE,
				name TEXT NOT NULL, description TEXT NOT NULL, secret INT NOT NULL, rules TEXT NOT NULL, value BLOB NOT NULL,
				UNIQUE(workspace_id,name));
			CREATE TABLE variable_refs(variable_id INT REFERENCES variables ON DELETE CASCADE, kind TEXT, item INT,
				PRIMARY KEY(kind,item,variable_id)) WITHOUT ROWID;
			CREATE INDEX variable_usage ON variable_refs(variable_id);
			CREATE TABLE monitor_addresses(monitor_id INTEGER PRIMARY KEY REFERENCES monitors ON DELETE CASCADE, template TEXT NOT NULL);
			PRAGMA user_version=8;`)
			return err
		}
		return nil
	})
}

// Keep one start time per monitor, independent of how long raw checks survive.
// Old rollups have no sample timestamps. Fall back to creation for those
// monitors unless the first hour of history is still available.
func addFirstCheck(tx *sql.Tx) error {
	if _, err := tx.Exec(`ALTER TABLE monitors ADD COLUMN first_check INT;
		UPDATE monitors SET first_check=created WHERE EXISTS
		(SELECT 1 FROM trend WHERE monitor_id=monitors.id)`); err != nil {
		return err
	}
	rows, err := tx.Query(`SELECT m.id,r.hour,r.checks FROM monitors m JOIN recent r ON r.monitor_id=m.id
		WHERE r.hour=(SELECT min(hour) FROM recent WHERE monitor_id=m.id)
		AND (m.first_check IS NULL OR m.created>=r.hour*3600)`)
	if err != nil {
		return err
	}
	defer rows.Close()
	first := map[int64]int64{}
	for rows.Next() {
		var id, h int64
		var b []byte
		if err := rows.Scan(&id, &h, &b); err != nil {
			return err
		}
		if cs := check.Decode(h, b); len(cs) > 0 {
			first[id] = cs[0].At
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for id, at := range first {
		if _, err := tx.Exec("UPDATE monitors SET first_check=? WHERE id=?", at, id); err != nil {
			return err
		}
	}
	return nil
}

// Tx runs f in a write transaction. The transaction commits if f returns nil.
func (d *DB) Tx(ctx context.Context, f func(*sql.Tx) error) error {
	tx, err := d.W.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (d *DB) Close() error {
	if d.R != nil {
		d.R.Close()
	}
	return d.W.Close()
}
