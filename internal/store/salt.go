package store

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/helv-io/ghook/internal/secrets"
)

// saltPath is secrets.salt next to the key file, or next to the database.
func saltPath(dbPath, keyFile string) string {
	dir := filepath.Dir(strings.TrimPrefix(dbPath, "file:"))
	if keyFile != "" {
		dir = filepath.Dir(keyFile)
	}
	return filepath.Join(dir, "secrets.salt")
}

func readSalt(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) < 16 {
		return nil, fmt.Errorf("secrets: %s is not a valid salt file", path)
	}
	return b, nil
}

func writeSalt(path string, salt []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(base64.RawStdEncoding.EncodeToString(salt) + "\n")
	if serr := f.Sync(); werr == nil {
		werr = serr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// openPassphrase opens a database whose instance key is a passphrase.
//
// With secrets.salt present the key is scrypt(passphrase, salt). Without it the
// database was written with the legacy fixed salt: it is opened with that key,
// every value sealed by the instance key is re-sealed under a salted key in one
// transaction, and the salt file is installed. secrets.salt.new marks a
// re-key in flight so a crash between commit and rename is recovered.
func openPassphrase(path, pass, saltFile string) (*DB, error) {
	const src = "SECRETS_KEY"
	if salt, err := readSalt(saltFile); err == nil {
		box, err := secrets.FromPassphrase(pass, salt)
		if err != nil {
			return nil, err
		}
		return openWith(path, box, src)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	legacy, err := secrets.FromPassphrase(pass, nil)
	if err != nil {
		return nil, err
	}
	pending := saltFile + ".new"
	if salt, err := readSalt(pending); err == nil {
		box, err := secrets.FromPassphrase(pass, salt)
		if err != nil {
			return nil, err
		}
		d, err := openWith(path, box, src)
		if err != nil {
			return nil, err
		}
		if d.opensWith(box) {
			if err := os.Rename(pending, saltFile); err != nil {
				_ = d.Close()
				return nil, err
			}
			return d, nil
		}
		_ = d.Close()
		_ = os.Remove(pending)
	}
	d, err := openWith(path, legacy, src)
	if err != nil {
		return nil, err
	}
	if err := d.rekeySalted(pass, saltFile); err != nil {
		// The legacy key still opens everything; run on it and try again next start.
		log.Printf("secrets: could not move SECRETS_KEY to a per-install salt: %v", err)
	}
	return d, nil
}

// opensWith reports whether box is the instance key of this database. A
// database with nothing sealed by the instance key accepts any key.
func (d *DB) opensWith(box *secrets.Box) bool {
	kek, err := secrets.NewLocalKEK(box.Key(), "check")
	if err != nil {
		return false
	}
	var blob string
	err = d.SQL.QueryRow(`SELECT wrapped_dek FROM user_keys LIMIT 1`).Scan(&blob)
	if err == nil {
		_, err = kek.Unwrap(blob)
		return err == nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false
	}
	ok := true
	_ = d.eachSealedV1(func(table, col string, rowid, uid int64, v string) error {
		if _, err := box.Derive(uid).Open(v); err != nil {
			if _, err := box.Open(v); err != nil {
				ok = false
			}
		}
		return errStop
	})
	return ok
}

var errStop = errors.New("stop")

// eachSealedV1 calls fn for every enc:v1 value in any text column. uid is the
// row's user_id, or 0 when the table has none. Values are collected first so
// fn may write.
func (d *DB) eachSealedV1(fn func(table, col string, rowid, uid int64, v string) error) error {
	type cell struct {
		table, col string
		rowid, uid int64
		v          string
	}
	tables, err := d.tableNames()
	if err != nil {
		return err
	}
	var cells []cell
	for _, t := range tables {
		cols, hasUser := d.textColumns(t)
		for _, c := range cols {
			uidExpr := "0"
			if hasUser {
				uidExpr = "user_id"
			}
			rows, err := d.SQL.Query(`SELECT rowid, ` + uidExpr + `, "` + c + `" FROM "` + t + `" WHERE "` + c + `" LIKE 'enc:v1:%'`)
			if err != nil {
				return err
			}
			for rows.Next() {
				var x cell
				x.table, x.col = t, c
				if err := rows.Scan(&x.rowid, &x.uid, &x.v); err != nil {
					rows.Close()
					return err
				}
				cells = append(cells, x)
			}
			rows.Close()
		}
	}
	for _, x := range cells {
		if err := fn(x.table, x.col, x.rowid, x.uid, x.v); err != nil {
			return err
		}
	}
	return nil
}

func (d *DB) tableNames() ([]string, error) {
	rows, err := d.SQL.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (d *DB) textColumns(table string) (cols []string, hasUser bool) {
	rows, err := d.SQL.Query(`PRAGMA table_info("` + table + `")`)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt sql.NullString
		if rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk) != nil {
			continue
		}
		if name == "user_id" {
			hasUser = true
		}
		if strings.EqualFold(typ, "TEXT") {
			cols = append(cols, name)
		}
	}
	return cols, hasUser
}

// rekeySalted moves the instance key from the legacy fixed salt to a new
// random salt: data keys are re-wrapped and enc:v1 values re-sealed.
func (d *DB) rekeySalted(pass, saltFile string) error {
	salt, err := secrets.NewSalt()
	if err != nil {
		return err
	}
	next, err := secrets.FromPassphrase(pass, salt)
	if err != nil {
		return err
	}
	oldKEK, err := secrets.NewLocalKEK(d.root.Key(), d.Source)
	if err != nil {
		return err
	}
	newKEK, err := secrets.NewLocalKEK(next.Key(), d.Source)
	if err != nil {
		return err
	}
	type update struct {
		q    string
		args []any
	}
	var ups []update
	rows, err := d.SQL.Query(`SELECT user_id, wrapped_dek FROM user_keys`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var uid int64
		var blob string
		if err := rows.Scan(&uid, &blob); err != nil {
			rows.Close()
			return err
		}
		dek, err := oldKEK.Unwrap(blob)
		if err != nil {
			rows.Close()
			return fmt.Errorf("user %d: %w", uid, err)
		}
		nb, err := newKEK.Wrap(dek)
		if err != nil {
			rows.Close()
			return err
		}
		ups = append(ups, update{`UPDATE user_keys SET wrapped_dek=? WHERE user_id=?`, []any{nb, uid}})
	}
	rows.Close()
	err = d.eachSealedV1(func(table, col string, rowid, uid int64, v string) error {
		plain, err := d.root.Derive(uid).Open(v)
		seal := next.Derive(uid)
		if err != nil && uid != 0 {
			plain, err = d.root.Open(v)
			seal = next
		}
		if err != nil {
			return fmt.Errorf("%s.%s row %d: %w", table, col, rowid, err)
		}
		ups = append(ups, update{`UPDATE "` + table + `" SET "` + col + `"=? WHERE rowid=?`, []any{seal.Seal(plain), rowid}})
		return nil
	})
	if err != nil {
		return err
	}
	pending := saltFile + ".new"
	if err := writeSalt(pending, salt); err != nil {
		return err
	}
	tx, err := d.SQL.Begin()
	if err != nil {
		_ = os.Remove(pending)
		return err
	}
	for _, u := range ups {
		if _, err := tx.Exec(u.q, u.args...); err != nil {
			_ = tx.Rollback()
			_ = os.Remove(pending)
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		_ = os.Remove(pending)
		return err
	}
	// Committed: the salted key is now the instance key. A failed rename is
	// recovered on the next start from secrets.salt.new.
	d.root, d.Box = next, next
	return os.Rename(pending, saltFile)
}
