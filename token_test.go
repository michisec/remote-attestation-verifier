package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// noVariable removes ATT_ADMIN_TOKEN until the end of the test.
func noVariable(t *testing.T) {
	t.Setenv("ATT_ADMIN_TOKEN", "")
	os.Unsetenv("ATT_ADMIN_TOKEN")
}

func write(t *testing.T, file, content string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestGeneratedToken(t *testing.T) {
	noVariable(t)
	options, file := filepath.Join(t.TempDir(), "options.json"), filepath.Join(t.TempDir(), "admin-token")
	if _, err := readToken(options, file); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("without a file: %v", err)
	}
	token, err := createToken(file)
	if err != nil || len(token) != 48 {
		t.Fatalf("got %q, %v", token, err)
	}
	if got, err := readToken(options, file); err != nil || got != token {
		t.Errorf("got %q, %v, want %q", got, err, token)
	}
	if entries, _ := os.ReadDir(filepath.Dir(file)); len(entries) != 1 {
		t.Errorf("temporary file left behind: %v", entries)
	}
	write(t, file, "short\n")
	if _, err := readToken(options, file); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a damaged file must be an error: %v", err)
	}
}

func TestTokenPrecedence(t *testing.T) {
	noVariable(t)
	options, file := filepath.Join(t.TempDir(), "options.json"), filepath.Join(t.TempDir(), "admin-token")
	if _, err := createToken(file); err != nil {
		t.Fatal(err)
	}
	write(t, options, `{"admin_token":"from-the-options"}`)
	if got, err := readToken(options, file); err != nil || got != "from-the-options" {
		t.Errorf("options: got %q, %v", got, err)
	}
	// Without a usable token the app must not start with one that nobody knows.
	for _, content := range []string{`{}`, `{"admin_token":null}`, `{"admin_token":"short"}`, `{`} {
		write(t, options, content)
		if got, err := readToken(options, file); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: got %q, %v", content, got, err)
		}
	}
	t.Setenv("ATT_ADMIN_TOKEN", "from-the-environment")
	if got, err := readToken(options, file); err != nil || got != "from-the-environment" {
		t.Errorf("environment must win: got %q, %v", got, err)
	}
	for _, bad := range []string{"", "short"} {
		t.Setenv("ATT_ADMIN_TOKEN", bad)
		if got, err := readToken(options, file); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%q: got %q, %v", bad, got, err)
		}
	}
}
