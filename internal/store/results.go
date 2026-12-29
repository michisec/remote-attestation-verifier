package store

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

// Rejected marks tokens without a valid signature or nonce. Anyone on the network can send them, so they
// say nothing about the device and do not count as its result.
const Rejected = "rejected"

// Result is a check result for the overview. Nothing is decided with it.
type Result struct {
	At               time.Time
	Result, Version  string
	AppHash, TEEHash []byte
	Reasons          []policy.Reason
}

// Length of the history per device. Rejected tokens cannot displace real results.
const (
	keepResults  = 200
	keepRejected = 20
)

func (s *Store) AddResult(device string, r Result) error {
	reasons, err := json.Marshal(r.Reasons)
	if err != nil {
		return err
	}
	return s.tx(func(tx *sql.Tx) error {
		if _, err := tx.Exec(`INSERT INTO results(device_id, at, result, version, app_hash, tee_hash, reasons) VALUES(?,?,?,?,?,?,?)`,
			device, r.At.UnixMilli(), r.Result, r.Version, r.AppHash, r.TEEHash, string(reasons)); err != nil {
			return err
		}
		keep := keepResults
		if r.Result == Rejected {
			keep = keepRejected
		}
		_, err := tx.Exec(`DELETE FROM results WHERE device_id = ?1 AND (result = ?2) = ?3 AND id NOT IN
			(SELECT id FROM results WHERE device_id = ?1 AND (result = ?2) = ?3 ORDER BY id DESC LIMIT ?4)`,
			device, Rejected, r.Result == Rejected, keep)
		return err
	})
}

func (s *Store) Results(device string, limit int) ([]Result, error) {
	rows, err := s.db.Query(`SELECT at, result, version, app_hash, tee_hash, reasons FROM results
		WHERE device_id = ? ORDER BY id DESC LIMIT ?`, device, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Result
	for rows.Next() {
		var r Result
		var at int64
		var reasons string
		if err := rows.Scan(&at, &r.Result, &r.Version, &r.AppHash, &r.TEEHash, &reasons); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(reasons), &r.Reasons); err != nil {
			return nil, err
		}
		r.At = time.UnixMilli(at)
		out = append(out, r)
	}
	return out, rows.Err()
}
