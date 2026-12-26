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

	"monitor/internal/secret"
)

//go:embed schema.sql
var schema string

const version = 1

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
	if d.R, err = open(path, "&mode=ro", 8); err != nil {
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
			_, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", version))
			return err
		}
		var sealed []byte
		if err := tx.QueryRow("SELECT v FROM meta WHERE k='key_check'").Scan(&sealed); err != nil {
			return err
		}
		if _, err := box.Open("meta", "key_check", sealed); err != nil {
			return ErrWrongKey
		}
		return nil
	})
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
