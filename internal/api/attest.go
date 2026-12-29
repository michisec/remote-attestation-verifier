package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/eat"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
	"github.com/michisec/remote-attestation-verifier/internal/store"
)

func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
	}
	if !decode(w, r, &req) {
		return
	}
	if _, err := s.Store.Device(req.DeviceID); err != nil {
		failStore(w, err)
		return
	}
	nonce := make([]byte, 32)
	rand.Read(nonce) // aborts the program instead of returning weak randomness
	now := s.Now()
	if err := s.Store.AddNonce(nonce, req.DeviceID, now, now.Add(s.NonceTTL)); err != nil {
		failStore(w, err)
		return
	}
	reply(w, http.StatusOK, map[string]any{"nonce": hexBytes(nonce), "expires_in": int(s.NonceTTL.Seconds())})
}

type verdict struct {
	DeviceID   string          `json:"device_id"`
	Result     string          `json:"result"`
	Reasons    []policy.Reason `json:"reasons"`
	VerifiedAt time.Time       `json:"verified_at"`
	Version    string          `json:"version,omitempty"`
	AppHash    hexBytes        `json:"app_hash,omitempty"`
	TEEHash    hexBytes        `json:"tee_hash,omitempty"`
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
		Token    string `json:"token"`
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

	v := verdict{DeviceID: device.ID, VerifiedAt: s.Now().UTC()}
	claims, reason := s.authenticate(device, req.Token, v.VerifiedAt)
	if reason != nil {
		v.Result, v.Reasons = policy.ResultUntrusted, []policy.Reason{*reason}
	} else if err := s.evaluate(device, claims, &v); err != nil {
		failStore(w, err)
		return
	}
	// Only for the overview. An error here does not change the result.
	shown := v.Result
	if reason != nil {
		shown = store.Rejected
	}
	if err := s.Store.AddResult(device.ID, store.Result{At: v.VerifiedAt, Result: shown, Version: v.Version,
		AppHash: v.AppHash, TEEHash: v.TEEHash, Reasons: v.Reasons}); err != nil {
		slog.Error("History", "err", err)
	}
	slog.Info("Checked", "device", device.ID, "result", v.Result, "reasons", len(v.Reasons))
	reply(w, http.StatusOK, v)
}

func (s *Server) authenticate(device store.Device, encoded string, now time.Time) (*eat.Claims, *policy.Reason) {
	reject := func(code, text string) (*eat.Claims, *policy.Reason) {
		return nil, &policy.Reason{Code: code, Level: policy.Untrusted, Text: text}
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return reject("invalid_token", "Token is not Base64")
	}
	token, err := eat.ParseToken(raw)
	if err != nil {
		return reject("invalid_token", err.Error())
	}
	if !slices.Equal(token.KID, device.Key.KID) {
		return reject("unknown_key", "Token is signed with a key that does not belong to this device")
	}
	claims, err := token.Verify(device.Key)
	switch {
	case errors.Is(err, eat.ErrAlgorithm):
		return reject("wrong_algorithm", err.Error())
	case errors.Is(err, eat.ErrSignature):
		return reject("invalid_signature", err.Error())
	case errors.Is(err, eat.ErrProfile):
		return reject("wrong_profile", err.Error())
	case err != nil:
		return reject("invalid_claims", err.Error())
	}
	switch err := s.Store.UseNonce(claims.Nonce, device.ID, now); {
	case errors.Is(err, store.ErrNonceUnknown):
		return reject("nonce_unknown", err.Error())
	case errors.Is(err, store.ErrNonceDevice):
		return reject("nonce_wrong_device", err.Error())
	case errors.Is(err, store.ErrNonceUsed):
		return reject("nonce_used", err.Error())
	case errors.Is(err, store.ErrNonceExpired):
		return reject("nonce_expired", err.Error())
	case err != nil:
		slog.Error("Nonce", "err", err)
		return reject("internal_error", "Nonce could not be checked")
	}
	return claims, nil
}

func (s *Server) evaluate(device store.Device, claims *eat.Claims, v *verdict) error {
	references, err := s.Store.References(device.ID)
	if err != nil {
		return err
	}
	previous, err := s.Store.State(device.ID)
	if err != nil {
		return err
	}
	level, reasons, reference := policy.Evaluate(policy.Input{
		Claims: claims, Device: device.Device, References: references, Previous: previous, Now: v.VerifiedAt,
	})
	v.Result = level.Result()
	v.Reasons, v.AppHash, v.TEEHash = reasons, claims.AppHash, claims.TEEHash
	if reference != nil {
		v.Version = reference.Version
	}
	state := policy.State{BootSeed: claims.BootSeed, Counter: claims.Counter, Chain: claims.Chain,
		SecureVersion: claims.SecureVersion, VerifiedAt: v.VerifiedAt}
	if previous != nil {
		state.SecureVersion = max(state.SecureVersion, previous.SecureVersion)
	}
	return s.Store.PutState(device.ID, state)
}
