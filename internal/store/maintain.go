package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"monitor/internal/secret"
)

// Backup writes a consistent copy of the database at path to target, also
// while the app is running.
func Backup(ctx context.Context, path, target string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	if _, err := os.Stat(target); err == nil {
		return fmt.Errorf("%s already exists. Choose another name", target)
	}
	db, err := open(path, "&mode=ro", 1)
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.ExecContext(ctx, "VACUUM INTO ?", target); err != nil {
		os.Remove(target)
		return err
	}
	return os.Chmod(target, 0o600)
}

// BackupTo writes a consistent copy of the database at path to w.
func BackupTo(ctx context.Context, path string, w io.Writer) error {
	tmp := path + ".backup"
	os.Remove(tmp) // left behind if an earlier backup was killed
	if err := Backup(ctx, path, tmp); err != nil {
		return err
	}
	defer os.Remove(tmp)
	f, err := os.Open(tmp)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

// Restore replaces the database at path with the backup in r. The database is
// untouched unless the backup is complete and box holds its key. Nothing else
// may use the database meanwhile.
func Restore(ctx context.Context, path string, r io.Reader, box *secret.Box) error {
	tmp := path + ".restore"
	clean := func() {
		for _, s := range []string{"", "-wal", "-shm", "-journal"} {
			os.Remove(tmp + s)
		}
	}
	clean()
	defer clean()
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, r)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := verify(ctx, tmp, box); errors.Is(err, ErrWrongKey) {
		return err
	} else if err != nil {
		return fmt.Errorf("this is not a complete backup. Nothing was changed: %w", err)
	}
	// An old log must not be applied to the new file.
	for _, s := range []string{"-wal", "-shm"} {
		if err := os.Remove(path + s); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.Rename(tmp, path)
}

func verify(ctx context.Context, path string, box *secret.Box) error {
	db, err := open(path, "&mode=ro", 1)
	if err != nil {
		return err
	}
	var v int
	var ok string
	err = db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v)
	if err == nil && v == 0 {
		err = errors.New("it does not contain this app's data")
	}
	if err == nil {
		err = db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&ok)
	}
	db.Close()
	if err == nil && ok != "ok" {
		err = errors.New(ok)
	}
	if err != nil {
		return err
	}
	d, err := Open(path, box)
	if err != nil {
		return err
	}
	// Sessions that were ended after the backup must not come back.
	_, err = d.W.ExecContext(ctx, "DELETE FROM sessions")
	return errors.Join(err, d.Close())
}

// secrets lists every encrypted column: its purpose, and the expressions for
// its key and for the row name it is bound to.
var secrets = []struct{ purpose, table, column, key, row string }{
	{"variable", "variables", "value", "id", "workspace_id||'/'||id||'/'||CASE WHEN secret THEN 'true' ELSE 'false' END"},
	{"password", "users", "pw", "id", "id"},
	{"header", "monitor_headers", "value", "monitor_id||'/'||name", "monitor_id||'/'||lower(name)"},
	{"body", "monitors", "request_body", "id", "id"},
	{"channel", "channels", "config", "id", "id"},
	{"meta", "meta", "v", "k", "k"},
}

// RotateKey encrypts all secrets again with a new key. Nothing changes if it
// returns an error.
func (d *DB) RotateKey(ctx context.Context, old, new *secret.Box) error {
	err := d.Tx(ctx, func(tx *sql.Tx) error {
		for _, s := range secrets {
			where := s.column + " IS NOT NULL"
			if s.table == "meta" {
				where = "k='key_check'"
			}
			rows, err := tx.Query(fmt.Sprintf("SELECT CAST(%s AS TEXT),CAST(%s AS TEXT),%s FROM %s WHERE %s", s.key, s.row, s.column, s.table, where))
			if err != nil {
				return err
			}
			type item struct {
				key, row string
				value    []byte
			}
			var list []item
			for rows.Next() {
				var i item
				if err := rows.Scan(&i.key, &i.row, &i.value); err != nil {
					rows.Close()
					return err
				}
				list = append(list, i)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, i := range list {
				plain, err := old.Open(s.purpose, i.row, i.value)
				if err != nil {
					return fmt.Errorf("%s %s cannot be decrypted: %w", strings.TrimSuffix(s.table, "s"), i.key, err)
				}
				res, err := tx.Exec(fmt.Sprintf("UPDATE %s SET %s=? WHERE CAST(%s AS TEXT)=?", s.table, s.column, s.key), new.Seal(s.purpose, i.row, plain), i.key)
				if err != nil {
					return err
				}
				if n, _ := res.RowsAffected(); n != 1 {
					return errors.New("a secret changed while the key was being replaced")
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	// Remove copies encrypted with the old key from free pages and the log.
	for _, q := range []string{"VACUUM", "PRAGMA wal_checkpoint(TRUNCATE)"} {
		if _, err := d.W.ExecContext(ctx, q); err != nil {
			return fmt.Errorf("the key was replaced, but old copies could not be removed: %w", err)
		}
	}
	return nil
}
