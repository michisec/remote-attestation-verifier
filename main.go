// Verifier for ESPHome Remote Attestation.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/api"
	"github.com/michisec/remote-attestation-verifier/internal/store"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := env("ATT_LISTEN", ":8080")
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" { // the image has neither a shell nor curl
		_, port, err := net.SplitHostPort(addr)
		client := http.Client{Timeout: 3 * time.Second}
		if err == nil {
			var resp *http.Response
			if resp, err = client.Get("http://127.0.0.1:" + port + "/healthz"); err == nil && resp.StatusCode == http.StatusNoContent {
				return
			}
		}
		os.Exit(1)
	}
	db := env("ATT_DB", "/data/verifier.db")
	options, tokenFile := "/data/options.json", filepath.Join(filepath.Dir(db), "admin-token")
	if len(os.Args) > 1 && os.Args[1] == "token" {
		if err := printToken(options, tokenFile); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if err := run(addr, db, options, tokenFile); err != nil {
		slog.Error("Stopped", "err", err)
		os.Exit(1)
	}
}

func run(addr, dbFile, options, tokenFile string) error {
	token, err := readToken(options, tokenFile)
	if errors.Is(err, fs.ErrNotExist) {
		if token, err = createToken(tokenFile); err == nil {
			// Not the token itself, logs are kept and passed on.
			slog.Info("Admin token generated. Show it with /verifier token in the container, for example: docker compose exec verifier /verifier token")
		}
	}
	if err != nil {
		return err
	}
	ttl, err := time.ParseDuration(env("ATT_NONCE_TTL", "60s"))
	if err != nil || ttl < time.Second || ttl > time.Hour {
		return errors.New("ATT_NONCE_TTL must be between 1s and 1h")
	}
	db, err := store.Open(dbFile)
	if err != nil {
		return err
	}
	defer db.Close()

	s := &api.Server{Store: db, AdminToken: token, NonceTTL: ttl, Now: time.Now}
	server := &http.Server{Addr: addr, Handler: s.Handler(), ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	slog.Info("Verifier is running", "addr", addr)
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
