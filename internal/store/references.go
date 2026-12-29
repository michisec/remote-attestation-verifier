package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

// PutReference allows a firmware. replace forbids all earlier versions of the device.
func (s *Store) PutReference(device string, r policy.Reference, replace bool) error {
	checks, err := json.Marshal(r.RequiredChecks)
	if err != nil {
		return err
	}
	return s.tx(func(tx *sql.Tx) error {
		if replace {
			if _, err := tx.Exec(`DELETE FROM reference_values WHERE device_id = ?`, device); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO reference_values VALUES(?,?,?,?,?,?,?)`,
			device, r.AppHash, r.TEEHash, r.Version, string(checks), int64(r.IntervalMax/time.Second), r.KeyStorage); err != nil {
			return err
		}
		return markSource(tx, device, r)
	})
}

func (s *Store) DeleteReference(device string, appHash, teeHash []byte) error {
	result, err := s.db.Exec(`DELETE FROM reference_values WHERE device_id = ? AND app_hash = ? AND tee_hash = ?`,
		device, appHash, teeHash)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrNotFound)
	}
	return nil
}

func (s *Store) References(device string) ([]policy.Reference, error) {
	rows, err := s.db.Query(`SELECT app_hash, tee_hash, version, required_checks, interval_max, key_storage,
		EXISTS(SELECT 1 FROM references_from_device d WHERE d.device_id = r.device_id AND d.app_hash = r.app_hash
			AND d.tee_hash = r.tee_hash)
		FROM reference_values r WHERE device_id = ?`, device)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Reference
	for rows.Next() {
		var r policy.Reference
		var checks string
		var seconds int64
		var fromDevice bool
		if err := rows.Scan(&r.AppHash, &r.TEEHash, &r.Version, &checks, &seconds, &r.KeyStorage, &fromDevice); err != nil {
			return nil, err
		}
		if fromDevice {
			r.Source = policy.FromDevice
		}
		if err := json.Unmarshal([]byte(checks), &r.RequiredChecks); err != nil {
			return nil, err
		}
		r.IntervalMax = time.Duration(seconds) * time.Second
		out = append(out, r)
	}
	return out, rows.Err()
}
