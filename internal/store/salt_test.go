package store

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/helv-io/ghook/internal/secrets"
)

const testPass = "a long passphrase, not base64"

// legacyDB writes data the way a pre-salt version did: instance key from the
// passphrase with the fixed salt, a per-user DEK, an instance secret and an
// enc:v1 value sealed with the derived user key.
func legacyDB(t *testing.T, dbPath string) {
	t.Helper()
	box, err := secrets.FromPassphrase(testPass, nil)
	if err != nil {
		t.Fatal(err)
	}
	db, err := openWith(dbPath, box, "SECRETS_KEY")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	scoped, u, err := db.EnsureAndUse("sub-ada", "ada@example.com", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.SaveTarget(Target{Name: "ops", URL: "https://bot.example.com/hook"}, "hook-secret", false); err != nil {
		t.Fatal(err)
	}
	if err := db.Instance().SetSecret("session_secret", "instance-value"); err != nil {
		t.Fatal(err)
	}
	v1 := box.Derive(u.ID).Seal("legacy-v1-value")
	if _, err := db.SQL.Exec(`INSERT INTO settings(user_id, key, value) VALUES(?, 'legacy', ?)`, u.ID, v1); err != nil {
		t.Fatal(err)
	}
}

func checkData(t *testing.T, db *DB) {
	t.Helper()
	scoped, _, err := db.EnsureAndUse("sub-ada", "ada@example.com", "Ada")
	if err != nil {
		t.Fatal(err)
	}
	tg, ok, err := scoped.TargetByName("ops", true)
	if err != nil || !ok || tg.Secret() != "hook-secret" {
		t.Fatalf("target secret ok=%v err=%v", ok, err)
	}
	if v, ok, err := db.Instance().OpenSecret("session_secret"); err != nil || !ok || v != "instance-value" {
		t.Fatalf("instance secret %q %v %v", v, ok, err)
	}
	var raw string
	if err := db.SQL.QueryRow(`SELECT value FROM settings WHERE key='legacy'`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if v, err := scoped.openSealed(raw); err != nil || v != "legacy-v1-value" {
		t.Fatalf("v1 value %q %v", v, err)
	}
}

func TestPassphraseMovesToPerInstallSalt(t *testing.T) {
	dir := t.TempDir()
	dbPath, keyFile := filepath.Join(dir, "ghook.db"), filepath.Join(dir, "secrets.key")
	legacyDB(t, dbPath)

	db, err := Open(dbPath, testPass, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	salt, err := readSalt(filepath.Join(dir, "secrets.salt"))
	if err != nil || len(salt) < 16 {
		t.Fatalf("salt file: %v", err)
	}
	checkData(t, db)
	legacy, _ := secrets.FromPassphrase(testPass, nil)
	if db.opensWith(legacy) {
		t.Fatal("the fixed-salt key still opens the database after migration")
	}
	_ = db.Close()

	// A second start reads the salt and changes nothing.
	db, err = Open(dbPath, testPass, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	checkData(t, db)
	again, _ := readSalt(filepath.Join(dir, "secrets.salt"))
	if string(again) != string(salt) {
		t.Fatal("salt changed on restart")
	}
	_ = db.Close()
}

func TestFreshPassphraseInstallsGetDifferentSalts(t *testing.T) {
	var salts []string
	for i := 0; i < 2; i++ {
		dir := t.TempDir()
		db, err := Open(filepath.Join(dir, "ghook.db"), testPass, filepath.Join(dir, "secrets.key"))
		if err != nil {
			t.Fatal(err)
		}
		_ = db.Close()
		s, err := readSalt(filepath.Join(dir, "secrets.salt"))
		if err != nil {
			t.Fatal(err)
		}
		salts = append(salts, string(s))
	}
	if salts[0] == salts[1] {
		t.Fatal("two installs share a salt")
	}
}

// A crash after the re-key commit but before the rename leaves secrets.salt.new.
func TestPendingSaltIsRecovered(t *testing.T) {
	dir := t.TempDir()
	dbPath, keyFile := filepath.Join(dir, "ghook.db"), filepath.Join(dir, "secrets.key")
	legacyDB(t, dbPath)
	db, err := Open(dbPath, testPass, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	saltFile := filepath.Join(dir, "secrets.salt")
	if err := os.Rename(saltFile, saltFile+".new"); err != nil {
		t.Fatal(err)
	}
	db, err = Open(dbPath, testPass, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := os.Stat(saltFile); err != nil {
		t.Fatal("pending salt was not installed")
	}
	checkData(t, db)
}

// A crash before the commit leaves a pending salt that does not match: it is
// discarded and the migration runs again.
func TestStalePendingSaltIsDiscarded(t *testing.T) {
	dir := t.TempDir()
	dbPath, keyFile := filepath.Join(dir, "ghook.db"), filepath.Join(dir, "secrets.key")
	legacyDB(t, dbPath)
	stale, _ := secrets.NewSalt()
	if err := writeSalt(filepath.Join(dir, "secrets.salt.new"), stale); err != nil {
		t.Fatal(err)
	}
	db, err := Open(dbPath, testPass, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	checkData(t, db)
	got, _ := readSalt(filepath.Join(dir, "secrets.salt"))
	if string(got) == string(stale) {
		t.Fatal("stale pending salt was installed")
	}
}

func TestRevokedSessionsPersistAndPurge(t *testing.T) {
	dir := t.TempDir()
	db, err := Open(filepath.Join(dir, "ghook.db"), "", filepath.Join(dir, "secrets.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	_ = db.RevokeSession("old", 100)
	_ = db.RevokeSession("live", 5000)
	if !db.SessionRevoked("old") || !db.SessionRevoked("live") || db.SessionRevoked("never") {
		t.Fatal("revocation lookup")
	}
	list, err := db.RevokedSessions(1000)
	if err != nil || len(list) != 1 || list["live"] != 5000 {
		t.Fatalf("in force: %v %v", list, err)
	}
	if n, _ := db.PurgeRevokedSessions(1000); n != 1 || db.SessionRevoked("old") {
		t.Fatalf("purge removed %d", n)
	}
}
