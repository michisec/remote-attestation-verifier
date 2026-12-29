package api

import (
	"bytes"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/michisec/remote-attestation-verifier/device"
	"github.com/michisec/remote-attestation-verifier/internal/eat"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
	"github.com/michisec/remote-attestation-verifier/internal/store"
)

var validID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

func (s *Server) putDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID   string   `json:"device_id"`
		UEID       hexBytes `json:"ueid"`
		OEMID      hexBytes `json:"oemid"`
		PublicKey  string   `json:"public_key"`
		Profile    string   `json:"profile"`
		SecureBoot *bool    `json:"secure_boot"`
		Replace    bool     `json:"replace"`
	}
	if !decode(w, r, &req) {
		return
	}
	if !validDevice(req.DeviceID, req.UEID, req.OEMID) || req.SecureBoot == nil {
		fail(w, http.StatusBadRequest, "device_id, ueid (33 bytes, type 01), oemid (16 bytes) and secure_boot are required")
		return
	}
	key, err := eat.NewKey(req.PublicKey, req.Profile)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	d := store.Device{ID: req.DeviceID, Key: key,
		Device: policy.Device{UEID: req.UEID, OEMID: req.OEMID, SecureBoot: *req.SecureBoot}}
	if err := s.Store.PutDevice(d, req.Replace); err != nil {
		failStore(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]any{"device_id": d.ID, "kid": hexBytes(key.KID)})
}

func validDevice(id string, ueid, oemid []byte) bool {
	return validID.MatchString(id) && len(ueid) == 33 && ueid[0] == 1 && len(oemid) == 16
}

// putIdentity registers a device with the identity exactly as the device sends it, so that the caller does not
// need to understand it. Secure Boot cannot be proven remotely, confirming it is reserved for attctl.
func (s *Server) putIdentity(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
		Identity []byte `json:"identity"` // Base64
		Replace  bool   `json:"replace"`
	}
	if !decode(w, r, &req) {
		return
	}
	identity, err := device.ParseIdentity(req.Identity)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid identity: "+err.Error())
		return
	}
	ueid, _ := hex.DecodeString(identity.UEID)
	oemid, _ := hex.DecodeString(identity.OEMID)
	if !validDevice(req.DeviceID, ueid, oemid) {
		fail(w, http.StatusBadRequest, "device_id and an identity with ueid (33 bytes, type 01) and oemid (16 bytes) are required")
		return
	}
	key, err := eat.NewKey(identity.PublicKey, identity.Profile)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	// The same device again changes nothing. It keeps its state and a confirmed Secure Boot, and enrolling
	// can be repeated when a later step failed.
	switch known, err := s.Store.Device(req.DeviceID); {
	case err == nil && bytes.Equal(known.Key.KID, key.KID) && bytes.Equal(known.UEID, ueid) && bytes.Equal(known.OEMID, oemid):
		reply(w, http.StatusOK, map[string]any{"device_id": known.ID, "kid": hexBytes(key.KID)})
		return
	case err != nil && !errors.Is(err, store.ErrNotFound):
		failStore(w, err)
		return
	}
	d := store.Device{ID: req.DeviceID, Key: key, Device: policy.Device{UEID: ueid, OEMID: oemid}}
	if err := s.Store.PutDevice(d, req.Replace); err != nil {
		failStore(w, err)
		return
	}
	slog.Info("Device enrolled", "device", d.ID, "replace", req.Replace)
	reply(w, http.StatusCreated, map[string]any{"device_id": d.ID, "kid": hexBytes(key.KID)})
}

func (s *Server) putReference(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID       string   `json:"device_id"`
		AppHash        hexBytes `json:"app_hash"`
		TEEHash        hexBytes `json:"tee_hash"`
		Version        string   `json:"version"`
		RequiredChecks []string `json:"required_checks"`
		IntervalMax    int64    `json:"interval_max"`
		KeyStorage     string   `json:"key_storage"`
		Replace        bool     `json:"replace"`
	}
	if !decode(w, r, &req) {
		return
	}
	unknownCheck := slices.ContainsFunc(req.RequiredChecks, func(n string) bool { return !slices.Contains(eat.CheckNames[:], n) })
	validStorage := req.KeyStorage == policy.KeyStorageDevelopment || req.KeyStorage == policy.KeyStorageRelease
	if len(req.AppHash) != 32 || len(req.TEEHash) != 32 || unknownCheck || req.RequiredChecks == nil ||
		req.IntervalMax < 0 || req.IntervalMax > policy.MaxIntervalSeconds || !validStorage {
		fail(w, http.StatusBadRequest, "app_hash, tee_hash (32 bytes each), required_checks and key_storage are required")
		return
	}
	if _, err := s.Store.Device(req.DeviceID); err != nil {
		failStore(w, err)
		return
	}
	ref := policy.Reference{AppHash: req.AppHash, TEEHash: req.TEEHash, Version: req.Version,
		RequiredChecks: req.RequiredChecks, IntervalMax: time.Duration(req.IntervalMax) * time.Second, KeyStorage: req.KeyStorage}
	if err := s.Store.PutReference(req.DeviceID, ref, req.Replace); err != nil {
		failStore(w, err)
		return
	}
	reply(w, http.StatusCreated, map[string]any{"device_id": req.DeviceID})
}

func (s *Server) deleteReference(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string   `json:"device_id"`
		AppHash  hexBytes `json:"app_hash"`
		TEEHash  hexBytes `json:"tee_hash"`
	}
	if !decode(w, r, &req) {
		return
	}
	switch err := s.Store.DeleteReference(req.DeviceID, req.AppHash, req.TEEHash); {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "This firmware is not registered for the device")
	case err != nil:
		failStore(w, err)
	default:
		reply(w, http.StatusOK, map[string]any{"device_id": req.DeviceID})
	}
}
