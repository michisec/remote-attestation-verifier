package store

import (
	"database/sql"
	"errors"
	"time"

	_ "modernc.org/sqlite"
)

// maxOpenPerDevice limits how many unused nonces a device can have at the same time.
const maxOpenPerDevice = 20

func (s *Store) AddNonce(nonce []byte, device string, now, expires time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		// Expired nonces stay for an hour, so that "expired" and "unknown" can be told apart.
		if _, err := tx.Exec(`DELETE FROM nonces WHERE expires < ?`, now.Add(-time.Hour).UnixMilli()); err != nil {
			return err
		}
		var open int
		err := tx.QueryRow(`SELECT count(*) FROM nonces WHERE device_id = ? AND used = 0 AND expires > ?`,
			device, now.UnixMilli()).Scan(&open)
		if err != nil {
			return err
		}
		if open >= maxOpenPerDevice {
			return ErrTooMany
		}
		_, err = tx.Exec(`INSERT INTO nonces(nonce, device_id, expires) VALUES(?,?,?)`, nonce, device, expires.UnixMilli())
		return err
	})
}

// UseNonce invalidates a nonce. That works at most once for each nonce.
func (s *Store) UseNonce(nonce []byte, device string, now time.Time) error {
	return s.tx(func(tx *sql.Tx) error {
		var owner string
		var expires int64
		var used bool
		err := tx.QueryRow(`SELECT device_id, expires, used FROM nonces WHERE nonce = ?`, nonce).Scan(&owner, &expires, &used)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return ErrNonceUnknown
		case err != nil:
			return err
		case owner != device:
			return ErrNonceDevice
		case used:
			return ErrNonceUsed
		case now.UnixMilli() >= expires:
			return ErrNonceExpired
		}
		_, err = tx.Exec(`UPDATE nonces SET used = 1 WHERE nonce = ?`, nonce)
		return err
	})
}
