package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/michisec/remote-attestation-verifier/internal/eat"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
	"github.com/michisec/remote-attestation-verifier/internal/store"
)

func TestDeleteReference(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	public, err := eat.NewKey(string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		"https://github.com/michisec/remote-attestation-verifier/eat-profile/es256-v1")
	if err != nil {
		t.Fatal(err)
	}
	if err := db.PutDevice(store.Device{ID: "d", Key: public, Device: policy.Device{UEID: make([]byte, 33), OEMID: make([]byte, 16)}}, false); err != nil {
		t.Fatal(err)
	}
	old := strings.Repeat("a", 64)
	for _, app := range []byte{0xaa, 0xbb} {
		hash := []byte(strings.Repeat(string([]byte{app}), 32))
		if err := db.PutReference("d", policy.Reference{AppHash: hash, TEEHash: hash, RequiredChecks: []string{}}, false); err != nil {
			t.Fatal(err)
		}
	}
	handler := (&Server{Store: db, AdminToken: "secret"}).Handler()
	remove := func(app, token string) int {
		r := httptest.NewRequest(http.MethodDelete, "/reference-values",
			strings.NewReader(`{"device_id":"d","app_hash":"`+app+`","tee_hash":"`+app+`"}`))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	for _, step := range []struct {
		app, token string
		status     int
	}{{old, "wrong", 401}, {old, "secret", 200}, {old, "secret", 404}} {
		if got := remove(step.app, step.token); got != step.status {
			t.Fatalf("remove with %q: %d, want %d", step.token, got, step.status)
		}
	}
	left, err := db.References("d")
	if err != nil || len(left) != 1 || left[0].AppHash[0] != 0xbb {
		t.Fatalf("left %v %v", left, err)
	}
}
