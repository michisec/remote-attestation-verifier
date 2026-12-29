package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type settings struct {
	Verifier   string            `json:"verifier"`
	AdminToken string            `json:"admin_token"`
	Hosts      map[string]string `json:"hosts"` // device name -> last used address

	path string
}

func loadSettings() (*settings, error) {
	s := &settings{Hosts: map[string]string{}, path: os.Getenv("ATTCTL_CONFIG")}
	if s.path == "" {
		folder, err := os.UserConfigDir()
		if err != nil {
			return nil, err
		}
		s.path = filepath.Join(folder, "attctl", "config.json")
	}
	content, err := os.ReadFile(s.path)
	if err == nil {
		err = json.Unmarshal(content, s)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if s.Hosts == nil {
		s.Hosts = map[string]string{}
	}
	if v := os.Getenv("ATT_VERIFIER"); v != "" {
		s.Verifier = v
	}
	if v := os.Getenv("ATT_ADMIN_TOKEN"); v != "" {
		s.AdminToken = v
	}
	return s, err
}

func (s *settings) save() error {
	content, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	return writePrivate(s.path, content) // contains the admin token
}

// writePrivate replaces a file in one step, so that it is never incomplete. Afterwards only the user can read it,
// even if the previous file had other permissions.
func writePrivate(path string, content []byte) error {
	if target, err := filepath.EvalSymlinks(path); err == nil {
		path = target // keep a link to a file elsewhere
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*") // created with 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // fails after renaming, that is intended
	_, err = f.Write(content)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func (s *settings) rememberHost(name, host string) error {
	if s.Hosts[name] == host {
		return nil
	}
	// Reload so that values from environment variables do not end up in the file.
	stored := &settings{path: s.path}
	if content, err := os.ReadFile(s.path); err == nil {
		if err := json.Unmarshal(content, stored); err != nil {
			return err
		}
	}
	if stored.Hosts == nil {
		stored.Hosts = map[string]string{}
	}
	stored.Hosts[name], s.Hosts[name] = host, host
	return stored.save()
}
