package api

import (
	"bytes"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/eat"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
	"github.com/michisec/remote-attestation-verifier/internal/store"
)

// referenceFromDevice allows what the device measures right now. This is trust on first use: nothing says
// that it is the firmware somebody built. The token must pass all other checks.
func (s *Server) referenceFromDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID    string `json:"device_id"`
		Token       string `json:"token"`
		Version     string `json:"version"`      // not part of the token
		IntervalMax int64  `json:"interval_max"` // not part of the token, 0 without runtime checks
	}
	if !decode(w, r, &req) {
		return
	}
	device, err := s.Store.Device(req.DeviceID)
	if err != nil {
		failStore(w, err)
		return
	}
	s.verifying.Lock()
	defer s.verifying.Unlock()

	now := s.Now().UTC()
	claims, reason := s.authenticate(device, req.Token, now)
	if reason != nil {
		fail(w, http.StatusUnprocessableEntity, reason.Text)
		return
	}
	ref := measuredReference(claims, req.Version, req.IntervalMax)
	if req.IntervalMax < 0 || req.IntervalMax > policy.MaxIntervalSeconds || len(ref.RequiredChecks) > 0 && ref.IntervalMax == 0 {
		fail(w, http.StatusUnprocessableEntity,
			"the device does not report how often it checks itself. Update its firmware or upload the firmware file")
		return
	}
	references, err := s.Store.References(device.ID)
	if err != nil {
		failStore(w, err)
		return
	}
	// A reference from a file says more and must not be overwritten.
	if slices.ContainsFunc(references, func(f policy.Reference) bool {
		return bytes.Equal(f.AppHash, ref.AppHash) && bytes.Equal(f.TEEHash, ref.TEEHash)
	}) {
		reply(w, http.StatusOK, map[string]any{"device_id": device.ID})
		return
	}
	if findings, err := s.findings(device, claims, ref, now); err != nil {
		failStore(w, err)
		return
	} else if findings != "" {
		fail(w, http.StatusUnprocessableEntity, "not taken over, fix this first: "+findings)
		return
	}
	if err := s.Store.PutReference(device.ID, ref, false); err != nil {
		failStore(w, err)
		return
	}
	slog.Info("Firmware taken from the device", "device", device.ID)
	reply(w, http.StatusCreated, map[string]any{"device_id": device.ID})
}

// measuredReference requires the checks that ran. The signing key counts as a development key, because
// the token does not say how it is stored.
func measuredReference(claims *eat.Claims, version string, intervalMax int64) policy.Reference {
	ref := policy.Reference{AppHash: claims.AppHash, TEEHash: claims.TEEHash, Version: version,
		RequiredChecks: []string{}, IntervalMax: time.Duration(intervalMax) * time.Second,
		KeyStorage: policy.KeyStorageDevelopment, Source: policy.FromDevice}
	for i, name := range eat.CheckNames {
		if claims.Checks[i] == eat.Success {
			ref.RequiredChecks = append(ref.RequiredChecks, name)
		}
	}
	return ref
}

// findings says why the device would be untrusted even with this reference, or nothing.
func (s *Server) findings(device store.Device, claims *eat.Claims, ref policy.Reference, now time.Time) (string, error) {
	previous, err := s.Store.State(device.ID)
	if err != nil {
		return "", err
	}
	_, reasons, _ := policy.Evaluate(policy.Input{
		Claims: claims, Device: device.Device, References: []policy.Reference{ref}, Previous: previous, Now: now,
	})
	var texts []string
	for _, r := range reasons {
		if r.Level == policy.Untrusted {
			texts = append(texts, r.Text)
		}
	}
	return strings.Join(texts, ". "), nil
}
