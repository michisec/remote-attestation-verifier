// Verifier for ESPHome Remote Attestation.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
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

// adminToken comes from the environment. The Home Assistant app cannot set variables,
// there the token is in the options file.
func adminToken(options string) string {
	if v := os.Getenv("ATT_ADMIN_TOKEN"); v != "" {
		return v
	}
	var o struct {
		AdminToken string `json:"admin_token"`
	}
	data, err := os.ReadFile(options)
	if err != nil || json.Unmarshal(data, &o) != nil {
		return ""
	}
	return o.AdminToken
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
	if err := run(addr); err != nil {
		slog.Error("Stopped", "err", err)
		os.Exit(1)
	}
}

func run(addr string) error {
	token := adminToken("/data/options.json")
	if len(token) < 16 {
		return errors.New("ATT_ADMIN_TOKEN (Home Assistant app: admin_token) must be set and have at least 16 characters")
	}
	ttl, err := time.ParseDuration(env("ATT_NONCE_TTL", "60s"))
	if err != nil || ttl < time.Second || ttl > time.Hour {
		return errors.New("ATT_NONCE_TTL must be between 1s and 1h")
	}
	db, err := store.Open(env("ATT_DB", "/data/verifier.db"))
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
