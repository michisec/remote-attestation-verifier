package store

import (
	"database/sql"

	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

// markSource remembers whether a reference was taken from the device. A later firmware file removes the mark.
func markSource(tx *sql.Tx, device string, r policy.Reference) error {
	query := `DELETE FROM references_from_device WHERE device_id = ? AND app_hash = ? AND tee_hash = ?`
	if r.Source == policy.FromDevice {
		query = `INSERT OR REPLACE INTO references_from_device VALUES(?,?,?)`
	}
	_, err := tx.Exec(query, device, r.AppHash, r.TEEHash)
	return err
}
