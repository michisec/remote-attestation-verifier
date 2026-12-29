package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/michisec/remote-attestation-verifier/client"
	"github.com/michisec/remote-attestation-verifier/device"
	"github.com/michisec/remote-attestation-verifier/esphome"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

type session struct {
	*settings
	project *project
	options
	out io.Writer
	key *string // API key as soon as it is known
}

func (s *session) run(command string) error {
	firmware, err := s.project.firmware()
	if err != nil && command != "check" {
		return fmt.Errorf("build is incomplete, please build again: %w", err)
	}
	if command == "firmware" && s.dryRun {
		content, err := json.MarshalIndent(firmware, "", "  ")
		for line := range strings.Lines(string(content)) {
			printf(s.out, "%s\n", strings.TrimSuffix(line, "\n"))
		}
		return err
	}

	r := client.Verifier{URL: s.Verifier, Token: s.AdminToken}
	if command == "test" {
		local, stop, err := startLocal()
		if err != nil {
			return err
		}
		defer stop()
		r = local
	} else if r.URL == "" {
		return errors.New("no verifier saved yet. First run: attctl setup --verifier http://ADDRESS:8080")
	}

	switch command {
	case "firmware":
		return s.putFirmware(r, firmware, s.replace)
	case "check":
		return s.check(r)
	case "enroll", "test":
		if err := s.enroll(r); err != nil {
			return err
		}
		if err := s.putFirmware(r, firmware, false); err != nil {
			return err
		}
		return s.check(r)
	case "deploy":
		return s.deploy(r, firmware)
	}
	return nil
}

func (s *session) address() string {
	switch {
	case s.host != "":
		return s.host
	case s.Hosts[s.project.name] != "":
		return s.Hosts[s.project.name]
	}
	return s.project.address
}

func (s *session) connect() (*esphome.Client, error) {
	if s.key == nil {
		key, err := s.project.apiKey()
		if err != nil && !(s.insecure && errors.Is(err, errUnencrypted)) {
			return nil, err
		}
		s.key = &key
	}
	address := s.address()
	c, err := esphome.Dial(context.Background(), address, *s.key)
	if err != nil {
		if errors.Is(err, esphome.ErrKey) {
			return nil, err
		}
		return nil, fmt.Errorf("no connection to %s (%w). Is the address right? You can set it with --host", address, err)
	}
	if c.Name != s.project.name {
		c.Close()
		return nil, fmt.Errorf("%[2]q answers at %[1]s, expected %[3]q", address, c.Name, s.project.name)
	}
	return c, s.rememberHost(c.Name, address)
}

func (s *session) enroll(r client.Verifier) error {
	c, err := s.connect()
	if err != nil {
		return err
	}
	defer c.Close()
	kid, err := r.Enroll(c, s.secureBoot, s.replace)
	if err != nil {
		var refused *client.Error
		if errors.As(err, &refused) && refused.Status == http.StatusConflict {
			return errors.New("the device is already registered. After erasing the flash or with a new key_id: attctl enroll --replace")
		}
		return err
	}
	printf(s.out, "Device %s registered, key fingerprint (kid): %s\n", c.Name, kid)
	return nil
}

func (s *session) putFirmware(r client.Verifier, f *device.Firmware, replace bool) error {
	f.Replace = replace
	if err := r.PutFirmware(f); err != nil {
		return err
	}
	if replace {
		printf(s.out, "Older firmware is no longer allowed\n")
	} else {
		printf(s.out, "Firmware registered: app %s, TEE %s\n", short(f.AppHash), short(f.TEEHash))
	}
	return nil
}

func (s *session) check(r client.Verifier) error {
	v, err := s.ask(r)
	if err != nil {
		return err
	}
	return s.show(v)
}

func (s *session) ask(r client.Verifier) (*client.Verdict, error) {
	c, err := s.connect()
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return r.Check(c)
}

func (s *session) show(v *client.Verdict) error {
	text := map[string]string{
		policy.ResultTrusted: "trusted", policy.ResultWarning: "valid, with limitations", policy.ResultUntrusted: "NOT TRUSTED",
	}[v.Result]
	if text == "" {
		return fmt.Errorf("unknown result %q", v.Result)
	}
	printf(s.out, "%s: %s\n", s.project.name, text)
	for _, reason := range v.Reasons {
		printf(s.out, "  - %s\n", reason.Text)
	}
	if v.Result == policy.ResultUntrusted {
		return errUntrusted
	}
	return nil
}

func short(hash string) string { return hash[:min(12, len(hash))] }
