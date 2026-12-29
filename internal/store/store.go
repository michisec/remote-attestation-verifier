// Package store keeps devices, reference values, nonces and the last state in SQLite.
package store

import (
	"database/sql"
	"errors"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrExists       = errors.New("already exists")
	ErrTooMany      = errors.New("too many open nonces")
	ErrNonceUnknown = errors.New("Nonce is unknown")
	ErrNonceDevice  = errors.New("Nonce was issued for another device")
	ErrNonceUsed    = errors.New("Nonce has already been used")
	ErrNonceExpired = errors.New("Nonce has expired")
)

const schema = `
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY, ueid BLOB NOT NULL UNIQUE, oemid BLOB NOT NULL, secure_boot INTEGER NOT NULL,
  kid BLOB NOT NULL UNIQUE, profile TEXT NOT NULL, public_key TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reference_values(
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  app_hash BLOB NOT NULL, tee_hash BLOB NOT NULL, version TEXT NOT NULL, required_checks TEXT NOT NULL,
  interval_max INTEGER NOT NULL, key_storage TEXT NOT NULL, PRIMARY KEY(device_id, app_hash, tee_hash));
CREATE TABLE IF NOT EXISTS references_from_device(
  device_id TEXT NOT NULL, app_hash BLOB NOT NULL, tee_hash BLOB NOT NULL, PRIMARY KEY(device_id, app_hash, tee_hash),
  FOREIGN KEY(device_id, app_hash, tee_hash) REFERENCES reference_values ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS nonces(
  nonce BLOB PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS states(
  device_id TEXT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
  bootseed BLOB NOT NULL, counter INTEGER NOT NULL, chain BLOB NOT NULL, secure_version INTEGER NOT NULL,
  verified_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS results(
  id INTEGER PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  at INTEGER NOT NULL, result TEXT NOT NULL, version TEXT NOT NULL, app_hash BLOB, tee_hash BLOB, reasons TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS results_by_device ON results(device_id, id);`

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=cache_size(-512)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) tx(f func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}
