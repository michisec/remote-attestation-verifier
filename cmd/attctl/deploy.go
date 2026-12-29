package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/michisec/remote-attestation-verifier/client"
	"github.com/michisec/remote-attestation-verifier/device"
	"github.com/michisec/remote-attestation-verifier/esphome"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

// Every attempt can leave a nonce open at the verifier, which allows 20 per device and minute.
// restartPoll must therefore stay above 3 seconds.
var restartDelay, restartPoll, restartTimeout = 5 * time.Second, 5 * time.Second, 2 * time.Minute

// runESPHome is a variable so that tests do not need ESPHome.
var runESPHome = (*exec.Cmd).Run

// esphomeCommand does not pass on the admin token: ESPHome runs code from the project and from packages.
func esphomeCommand(args ...string) *exec.Cmd {
	c := exec.Command("esphome", args...)
	c.Env = slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, "ATT_ADMIN_TOKEN=") })
	return c
}

func esphomeRun(args ...string) error {
	c := esphomeCommand(args...)
	c.Stdout, c.Stderr = os.Stdout, os.Stderr
	err := runESPHome(c)
	if errors.Is(err, exec.ErrNotFound) {
		return errors.New("esphome is not installed here, please run this in the dev container")
	} else if err != nil {
		return fmt.Errorf("esphome %s failed", args[0])
	}
	return nil
}

// deploy registers the firmware before uploading it, so the device never counts as unknown.
func (s *session) deploy(r client.Verifier, f *device.Firmware) error {
	c, err := s.connect() // check before registering whether the right device can be reached
	if err != nil {
		return err
	}
	c.Close()
	if err := s.putFirmware(r, f, false); err != nil {
		return err
	}
	if err := s.upload(); err != nil {
		return err
	}
	printf(s.out, "Waiting for the restart ...\n")
	time.Sleep(restartDelay)
	v, err := s.awaitFirmware(r, f)
	if err != nil {
		return err
	}
	if err := s.show(v); err != nil {
		return err
	}
	if s.replace {
		return s.putFirmware(r, f, true)
	}
	return nil
}

func (s *session) upload() error {
	host, _ := esphome.SplitAddress(s.address()) // the port belongs to the API, not to the update
	return esphomeRun("upload", s.project.yaml, "--device", host)
}

// awaitFirmware checks until the device proves that it runs f. "trusted" alone is not enough: the previous
// firmware is still allowed, and the device starts it again if it discards the update.
func (s *session) awaitFirmware(r client.Verifier, f *device.Firmware) (*client.Verdict, error) {
	for deadline := time.Now().Add(restartTimeout); ; time.Sleep(restartPoll) {
		v, err := s.ask(r)
		var refused *client.Error
		switch {
		case errors.As(err, &refused) && refused.Status != http.StatusTooManyRequests:
			return nil, err
		case err != nil:
			err = fmt.Errorf("the device could not be checked after the update: %w", err)
		case v.Runs(f):
			return v, nil
		case v.AppHash == "" && v.Result == policy.ResultUntrusted:
			return v, nil // the token was rejected, so the caller reports why and stops
		default:
			err = fmt.Errorf("the update did not take effect: the device runs app %s, TEE %s instead of app %s, TEE %s. "+
				"It probably discarded the update and started the previous firmware again, see the device log",
				short(v.AppHash), short(v.TEEHash), short(f.AppHash), short(f.TEEHash))
		}
		if time.Now().After(deadline) {
			return nil, err
		}
	}
}
