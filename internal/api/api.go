// Package api provides the verifier as a REST API.
package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/store"
)

type Server struct {
	Store      *store.Store
	AdminToken string
	NonceTTL   time.Duration
	Now        func() time.Time

	verifying sync.Mutex // reading, evaluating and writing the state belong together
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /devices", s.listDevices)
	mux.HandleFunc("POST /challenge", s.challenge)
	mux.HandleFunc("POST /verify", s.verify)
	mux.HandleFunc("POST /devices", s.admin(s.putDevice))
	mux.HandleFunc("POST /devices/from-identity", s.admin(s.putIdentity))
	mux.HandleFunc("POST /reference-values", s.admin(s.putReference))
	mux.HandleFunc("DELETE /reference-values", s.admin(s.deleteReference))
	mux.HandleFunc("POST /reference-values/from-device", s.admin(s.referenceFromDevice))
	return http.MaxBytesHandler(mux, 64<<10)
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	want := sha256.Sum256([]byte("Bearer " + s.AdminToken))
	return func(w http.ResponseWriter, r *http.Request) {
		got := sha256.Sum256([]byte(r.Header.Get("Authorization")))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			fail(w, http.StatusUnauthorized, "admin token is missing or wrong")
			return
		}
		next(w, r)
	}
}

type hexBytes []byte

func (h hexBytes) MarshalText() ([]byte, error) { return []byte(hex.EncodeToString(h)), nil }
func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

func decode(w http.ResponseWriter, r *http.Request, out any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		fail(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return false
	}
	return true
}

func failStore(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		fail(w, http.StatusNotFound, "device is not registered")
	case errors.Is(err, store.ErrExists):
		fail(w, http.StatusConflict, "device, UEID or key is already registered")
	case errors.Is(err, store.ErrTooMany):
		fail(w, http.StatusTooManyRequests, err.Error())
	default:
		slog.Error("Database", "err", err)
		fail(w, http.StatusInternalServerError, "internal error")
	}
}

func fail(w http.ResponseWriter, status int, text string) {
	reply(w, status, map[string]string{"error": text})
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}
