package store

const revokedSessionsSchema = `
CREATE TABLE IF NOT EXISTS revoked_sessions (
  nonce TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
`

// RevokeSession records a signed-out session until its cookie would expire,
// so a copied cookie stays dead across restarts.
func (d *DB) RevokeSession(nonce string, expiresAt int64) error {
	if nonce == "" {
		return nil
	}
	_, err := d.SQL.Exec(`INSERT INTO revoked_sessions(nonce, expires_at) VALUES(?, ?)
		ON CONFLICT(nonce) DO UPDATE SET expires_at=excluded.expires_at`, nonce, expiresAt)
	return err
}

// SessionRevoked reports whether a session nonce was revoked. An error counts as revoked.
func (d *DB) SessionRevoked(nonce string) bool {
	var n int
	if err := d.SQL.QueryRow(`SELECT count(*) FROM revoked_sessions WHERE nonce=?`, nonce).Scan(&n); err != nil {
		return true
	}
	return n > 0
}

// PurgeRevokedSessions drops revocations whose cookies have expired anyway.
func (d *DB) PurgeRevokedSessions(now int64) (int, error) {
	res, err := d.SQL.Exec(`DELETE FROM revoked_sessions WHERE expires_at<?`, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// RevokedSessions lists revocations still in force: nonce to expiry.
func (d *DB) RevokedSessions(now int64) (map[string]int64, error) {
	rows, err := d.SQL.Query(`SELECT nonce, expires_at FROM revoked_sessions WHERE expires_at>=?`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var n string
		var e int64
		if err := rows.Scan(&n, &e); err != nil {
			return nil, err
		}
		out[n] = e
	}
	return out, rows.Err()
}
