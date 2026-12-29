package main

import (
	"crypto/rand"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/michisec/remote-attestation-verifier/client"
	"github.com/michisec/remote-attestation-verifier/internal/api"
	"github.com/michisec/remote-attestation-verifier/internal/store"
)

// startLocal starts a verifier in this process, only for one test.
func startLocal() (client.Verifier, func(), error) {
	folder, err := os.MkdirTemp("", "attctl")
	if err != nil {
		return client.Verifier{}, nil, err
	}
	db, err := store.Open(filepath.Join(folder, "db"))
	if err != nil {
		os.RemoveAll(folder)
		return client.Verifier{}, nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		db.Close()
		os.RemoveAll(folder)
		return client.Verifier{}, nil, err
	}
	token := rand.Text()
	server := &http.Server{Handler: (&api.Server{Store: db, AdminToken: token, NonceTTL: time.Minute, Now: time.Now}).Handler()}
	go server.Serve(listener)
	stop := func() {
		server.Close()
		db.Close()
		os.RemoveAll(folder)
	}
	return client.Verifier{URL: "http://" + listener.Addr().String(), Token: token}, stop, nil
}
