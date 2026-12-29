package store

import (
	"database/sql"
	"errors"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

func (s *Store) State(device string) (*policy.State, error) {
	var st policy.State
	var at int64
	err := s.db.QueryRow(`SELECT bootseed, counter, chain, secure_version, verified_at FROM states WHERE device_id = ?`, device).
		Scan(&st.BootSeed, &st.Counter, &st.Chain, &st.SecureVersion, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	st.VerifiedAt = time.UnixMilli(at)
	return &st, nil
}

func (s *Store) PutState(device string, st policy.State) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO states VALUES(?,?,?,?,?,?)`,
		device, st.BootSeed, st.Counter, st.Chain, st.SecureVersion, st.VerifiedAt.UnixMilli())
	return err
}
