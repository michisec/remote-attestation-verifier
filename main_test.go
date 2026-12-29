package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAdminToken(t *testing.T) {
	options := filepath.Join(t.TempDir(), "options.json")
	t.Setenv("ATT_ADMIN_TOKEN", "")
	if got := adminToken(options); got != "" {
		t.Fatalf("without a file: %q", got)
	}
	for content, want := range map[string]string{`{"admin_token":"from-the-file"}`: "from-the-file", `{}`: "", `{`: ""} {
		if err := os.WriteFile(options, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := adminToken(options); got != want {
			t.Errorf("%s: got %q, want %q", content, got, want)
		}
	}
	t.Setenv("ATT_ADMIN_TOKEN", "from-the-environment")
	if got := adminToken(options); got != "from-the-environment" {
		t.Errorf("environment must win: %q", got)
	}
}
