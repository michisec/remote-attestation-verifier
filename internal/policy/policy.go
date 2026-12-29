// Package policy evaluates the claims of a token whose signature and nonce have already been checked.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/eat"
)

type Level int

const (
	Note Level = iota // a hint without influence on the result
	Warning
	Untrusted
)

func (l Level) MarshalText() ([]byte, error) {
	return []byte([...]string{"note", "warning", "untrusted"}[l]), nil
}

func (l *Level) UnmarshalText(text []byte) error {
	i := slices.Index([]string{"note", "warning", "untrusted"}, string(text))
	if i < 0 {
		return fmt.Errorf("unknown level %q", text)
	}
	*l = Level(i)
	return nil
}

// Results as the verifier reports them. A note does not lower the result.
const (
	ResultTrusted   = "trusted"
	ResultWarning   = "warning"
	ResultUntrusted = "untrusted"
)

func (l Level) Result() string {
	return [...]string{ResultTrusted, ResultWarning, ResultUntrusted}[l]
}

// How the TEE stores the signing key. In development mode it can be read from flash.
const (
	KeyStorageDevelopment = "development"
	KeyStorageRelease     = "release"
)

type Reason struct {
	Code  string `json:"code"`
	Level Level  `json:"level"`
	Text  string `json:"text"`
}

type Device struct {
	UEID       []byte
	OEMID      []byte
	SecureBoot bool
}

// MaxIntervalSeconds is the longest interval between runtime checks that a firmware may declare.
const MaxIntervalSeconds = 86400

// FromDevice marks a reference that was taken over from what the device measured, not from a build file.
const FromDevice = "device"

type Reference struct {
	AppHash        []byte
	TEEHash        []byte
	Version        string
	RequiredChecks []string
	IntervalMax    time.Duration // 0: no checks outside of requests
	KeyStorage     string
	Source         string // FromDevice, or empty for a firmware file
}

// State is the state from the last authentic token of the device.
type State struct {
	BootSeed      []byte
	Counter       uint32
	Chain         []byte
	SecureVersion uint16
	VerifiedAt    time.Time
}

type Input struct {
	Claims     *eat.Claims
	Device     Device
	References []Reference
	Previous   *State
	Now        time.Time

	reference *Reference // set by Evaluate, nil for unknown firmware
}

type rule func(Input) []Reason

var rules = []rule{identity, measurements, runtime, continuity, hardening}

func Evaluate(in Input) (Level, []Reason, *Reference) {
	for i, ref := range in.References {
		if bytes.Equal(ref.AppHash, in.Claims.AppHash) && bytes.Equal(ref.TEEHash, in.Claims.TEEHash) {
			in.reference = &in.References[i]
		}
	}
	level, reasons := Note, []Reason{}
	for _, r := range rules {
		for _, reason := range r(in) {
			level = max(level, reason.Level)
			reasons = append(reasons, reason)
		}
	}
	return level, reasons, in.reference
}

func untrusted(code, format string, args ...any) []Reason {
	return []Reason{{code, Untrusted, fmt.Sprintf(format, args...)}}
}

func identity(in Input) []Reason {
	if !bytes.Equal(in.Claims.UEID, in.Device.UEID) || !bytes.Equal(in.Claims.OEMID, in.Device.OEMID) {
		return untrusted("wrong_device", "UEID or OEM ID does not match the registered device")
	}
	return nil
}

func measurements(in Input) []Reason {
	if in.reference != nil {
		return nil
	}
	var known struct{ app, tee bool }
	for _, ref := range in.References {
		known.app = known.app || bytes.Equal(ref.AppHash, in.Claims.AppHash)
		known.tee = known.tee || bytes.Equal(ref.TEEHash, in.Claims.TEEHash)
	}
	switch {
	case known.app && known.tee:
		return untrusted("unknown_combination", "App and TEE are each known but do not belong together")
	case known.app:
		return untrusted("unknown_tee", "Unknown TEE hash")
	case known.tee:
		return untrusted("unknown_app", "Unknown app hash")
	}
	return untrusted("unknown_firmware", "App hash and TEE hash are unknown")
}

func runtime(in Input) (out []Reason) {
	for i, name := range eat.CheckNames {
		result := in.Claims.Checks[i]
		required := in.reference != nil && slices.Contains(in.reference.RequiredChecks, name)
		switch {
		case result == eat.Success:
		case result == eat.Fail:
			out = append(out, untrusted("check_failed", "Runtime check %s failed", name)...)
		case required:
			out = append(out, untrusted("check_missing", "Runtime check %s was not run (%s)", name, result)...)
		default:
			out = append(out, Reason{"check_not_enabled", Warning,
				fmt.Sprintf("Runtime check %s is not active in this firmware", name)})
		}
	}
	for _, name := range eat.CheckNames {
		if n := in.Claims.Violations[name]; n > 0 {
			out = append(out, untrusted("violation", "%d violations since boot in %s", n, name)...)
		}
	}
	for name := range in.Claims.Violations {
		if !slices.Contains(eat.CheckNames[:], name) {
			out = append(out, untrusted("violation", "Violation in an unknown check")...)
		}
	}
	return out
}

// maxChainSteps limits the computing effort: 5 million steps are almost 5 years at 30 s intervals.
const maxChainSteps = 5_000_000

// continuity checks counter and hash chain against the last token from the same boot.
func continuity(in Input) []Reason {
	c, prev := in.Claims, in.Previous
	if prev != nil && c.SecureVersion < prev.SecureVersion {
		return untrusted("secure_version", "Anti-rollback version has decreased")
	}
	sameBoot := prev != nil && bytes.Equal(prev.BootSeed, c.BootSeed)
	counter, chain := uint32(0), make([]byte, sha256.Size)
	if sameBoot {
		counter, chain = prev.Counter, prev.Chain
		if c.Counter <= counter {
			return untrusted("counter", "Measurement counter has not increased since the last check")
		}
		if ref := in.reference; ref != nil && ref.IntervalMax > 0 {
			// Tolerance of two intervals for rounding and shifted measurements.
			expected := int64(in.Now.Sub(prev.VerifiedAt)/ref.IntervalMax) - 2
			if int64(c.Counter-counter) < expected {
				return untrusted("too_few_checks", "%d runtime checks since the last request, expected at least %d",
					c.Counter-counter, expected)
			}
		}
	} else if c.Counter == 0 {
		return untrusted("counter", "No measurement has been run yet")
	}

	for _, n := range c.Violations {
		if n > 0 {
			return nil // already untrusted, and the intermediate results are not known
		}
	}
	if c.Counter-counter > maxChainSteps {
		return []Reason{{"chain_unchecked", Warning, "Hash chain is too long to recompute"}}
	}
	// Without a violation every measurement must have had the same result as the current one.
	for counter < c.Counter {
		counter++
		chain = NextChain(chain, counter, c.Checks)
	}
	if !bytes.Equal(chain, c.Chain) {
		return untrusted("chain", "Hash chain does not match the reported results")
	}
	return nil
}

// NextChain computes SHA256(chain || counter || results), see docs/eat-profile/token.md.
func NextChain(chain []byte, counter uint32, checks [len(eat.CheckNames)]eat.Result) []byte {
	buf := binary.BigEndian.AppendUint32(append(make([]byte, 0, 40), chain...), counter)
	for _, r := range checks {
		buf = append(buf, byte(r))
	}
	sum := sha256.Sum256(buf)
	return sum[:]
}

func hardening(in Input) (out []Reason) {
	warn := func(code, text string) { out = append(out, Reason{code, Warning, text}) }
	switch {
	case in.Device.SecureBoot && !in.Claims.OEMBoot:
		out = append(out, untrusted("secure_boot_mismatch", "Secure Boot is registered, but the device does not report it")...)
	case !in.Device.SecureBoot && in.Claims.OEMBoot:
		warn("secure_boot_unconfirmed", "The device reports Secure Boot, but it is not registered")
	case !in.Claims.OEMBoot:
		warn("secure_boot_off", "Secure Boot is not active")
	}
	if in.Claims.DebugStatus == 0 {
		warn("debug_enabled", "Debug interface is not locked")
	}
	if in.reference != nil && in.reference.KeyStorage != KeyStorageRelease {
		warn("key_storage", "Signing key is in development mode and can be read from flash")
	}
	if in.reference != nil && in.reference.Source == FromDevice {
		out = append(out, Reason{"reference_from_device", Note,
			"The allowed firmware was taken from the device, not from a build file"})
	}
	if !in.Claims.FlashEncryption {
		out = append(out, Reason{"flash_encryption_off", Note, "Flash encryption is not active"})
	}
	return out
}
