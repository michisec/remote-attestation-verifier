package store

import (
	"bytes"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"

	"github.com/michisec/remote-attestation-verifier/internal/eat"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

type Device struct {
	policy.Device
	ID  string
	Key eat.Key
}

// PutDevice creates a device. replace allows changing the key and discards the old state.
func (s *Store) PutDevice(d Device, replace bool) error {
	der, err := x509.MarshalPKIXPublicKey(d.Key.Public)
	if err != nil {
		return err
	}
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	return s.tx(func(tx *sql.Tx) error {
		var clash int
		err := tx.QueryRow(`SELECT count(*) FROM devices WHERE (id = ? AND NOT ?) OR (id != ? AND (ueid = ? OR kid = ?))`,
			d.ID, replace, d.ID, d.UEID, d.Key.KID).Scan(&clash)
		if err != nil {
			return err
		}
		if clash > 0 {
			return ErrExists
		}
		if _, err := tx.Exec(`DELETE FROM states WHERE device_id = ?`, d.ID); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO devices(id, ueid, oemid, secure_boot, kid, profile, public_key) VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET ueid=excluded.ueid, oemid=excluded.oemid, secure_boot=excluded.secure_boot,
			kid=excluded.kid, profile=excluded.profile, public_key=excluded.public_key`,
			d.ID, d.UEID, d.OEMID, d.SecureBoot, d.Key.KID, d.Key.Profile.URI, pub)
		return err
	})
}

func (s *Store) Device(id string) (Device, error) {
	d := Device{ID: id}
	var kid []byte
	var profile, pub string
	err := s.db.QueryRow(`SELECT ueid, oemid, secure_boot, kid, profile, public_key FROM devices WHERE id = ?`, id).
		Scan(&d.UEID, &d.OEMID, &d.SecureBoot, &kid, &profile, &pub)
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	} else if err != nil {
		return d, err
	}
	d.Key, err = eat.NewKey(pub, profile)
	if err == nil && !bytes.Equal(d.Key.KID, kid) {
		err = errors.New("stored key is corrupted")
	}
	return d, err
}

func (s *Store) DeviceIDs() ([]string, error) {
	rows, err := s.db.Query(`SELECT id FROM devices ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
