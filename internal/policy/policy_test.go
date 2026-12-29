package policy

import (
	"bytes"
	"testing"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/eat"
)

var now = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func fill(b byte, n int) []byte { return bytes.Repeat([]byte{b}, n) }

// input returns a fully trusted device after `runs` measurements.
func input(runs uint32) Input {
	c := &eat.Claims{UEID: fill(1, 33), OEMID: fill(2, 16), OEMBoot: true, DebugStatus: 4, BootSeed: fill(3, 16),
		AppHash: fill(4, 32), TEEHash: fill(5, 32), Checks: [4]eat.Result{1, 1, 1, 1}, FlashEncryption: true,
		Counter: runs, Violations: map[string]uint32{}}
	c.Chain = chain(make([]byte, 32), 0, runs, c.Checks)
	return Input{Claims: c, Now: now, Device: Device{UEID: fill(1, 33), OEMID: fill(2, 16), SecureBoot: true},
		References: []Reference{{AppHash: fill(4, 32), TEEHash: fill(5, 32), RequiredChecks: eat.CheckNames[:],
			IntervalMax: 120 * time.Second, KeyStorage: "release"}}}
}

func chain(start []byte, from, to uint32, checks [4]eat.Result) []byte {
	for from < to {
		from++
		start = NextChain(start, from, checks)
	}
	return start
}

func previous(in Input, counter uint32, age time.Duration) *State {
	return &State{BootSeed: in.Claims.BootSeed, Counter: counter, Chain: chain(make([]byte, 32), 0, counter, in.Claims.Checks),
		VerifiedAt: now.Add(-age)}
}

func TestRules(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Input)
		level  Level
		code   string
	}{
		{"trusted", func(*Input) {}, Note, ""},
		{"follow-up check", func(in *Input) { in.Previous = previous(*in, 5, 10*time.Minute) }, Note, ""},
		{"restart", func(in *Input) { p := previous(*in, 500, time.Minute); p.BootSeed = fill(9, 16); in.Previous = p }, Note, ""},
		{"flash encryption off", func(in *Input) { in.Claims.FlashEncryption = false }, Note, "flash_encryption_off"},

		{"debug on", func(in *Input) { in.Claims.DebugStatus = 0 }, Warning, "debug_enabled"},
		{"key in development mode", func(in *Input) { in.References[0].KeyStorage = "development" }, Warning, "key_storage"},
		{"Secure Boot off", func(in *Input) { in.Claims.OEMBoot = false; in.Device.SecureBoot = false }, Warning, "secure_boot_off"},
		{"Secure Boot only claimed", func(in *Input) { in.Device.SecureBoot = false }, Warning, "secure_boot_unconfirmed"},
		{"check not built in", func(in *Input) {
			in.References[0].RequiredChecks = []string{"iram"}
			in.Claims.Checks = [4]eat.Result{1, 4, 4, 4}
			in.Claims.Chain = chain(make([]byte, 32), 0, 10, in.Claims.Checks)
		}, Warning, "check_not_enabled"},

		{"Secure Boot disappeared", func(in *Input) { in.Claims.OEMBoot = false }, Untrusted, "secure_boot_mismatch"},
		{"foreign UEID", func(in *Input) { in.Claims.UEID = fill(8, 33) }, Untrusted, "wrong_device"},
		{"foreign OEM ID", func(in *Input) { in.Claims.OEMID = fill(8, 16) }, Untrusted, "wrong_device"},
		{"unknown app", func(in *Input) { in.Claims.AppHash = fill(8, 32) }, Untrusted, "unknown_app"},
		{"unknown TEE", func(in *Input) { in.Claims.TEEHash = fill(8, 32) }, Untrusted, "unknown_tee"},
		{"no reference values", func(in *Input) { in.References = nil }, Untrusted, "unknown_firmware"},
		{"app and TEE from different builds", func(in *Input) {
			in.References = []Reference{{AppHash: fill(4, 32), TEEHash: fill(6, 32)}, {AppHash: fill(7, 32), TEEHash: fill(5, 32)}}
		}, Untrusted, "unknown_combination"},
		{"check failed", func(in *Input) { in.Claims.Checks[1] = eat.Fail }, Untrusted, "check_failed"},
		{"check not run", func(in *Input) { in.Claims.Checks[2] = eat.NotRun }, Untrusted, "check_missing"},
		{"required check missing", func(in *Input) { in.Claims.Checks[3] = eat.Absent }, Untrusted, "check_missing"},
		{"earlier violation", func(in *Input) { in.Claims.Violations["vtables"] = 1 }, Untrusted, "violation"},
		{"violation of unknown kind", func(in *Input) { in.Claims.Violations["x"] = 1 }, Untrusted, "violation"},
		{"no measurement", func(in *Input) { in.Claims.Counter = 0; in.Claims.Chain = make([]byte, 32) }, Untrusted, "counter"},
		{"counter stands still", func(in *Input) { in.Previous = previous(*in, 10, time.Minute) }, Untrusted, "counter"},
		{"counter decreases", func(in *Input) { in.Previous = previous(*in, 11, time.Minute) }, Untrusted, "counter"},
		{"timer stopped", func(in *Input) { in.Previous = previous(*in, 9, time.Hour) }, Untrusted, "too_few_checks"},
		{"wrong chain", func(in *Input) { in.Claims.Chain = fill(0, 32) }, Untrusted, "chain"},
		{"wrong chain since last check", func(in *Input) {
			in.Previous = previous(*in, 5, time.Minute)
			in.Previous.Chain = fill(7, 32)
		}, Untrusted, "chain"},
		{"chain too long", func(in *Input) { in.Claims.Counter = maxChainSteps + 1 }, Warning, "chain_unchecked"},
		{"anti-rollback decreased", func(in *Input) {
			in.Previous = previous(*in, 5, time.Minute)
			in.Previous.SecureVersion = 1
		}, Untrusted, "secure_version"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := input(10)
			c.change(&in)
			level, reasons, _ := Evaluate(in)
			found := c.code == "" && len(reasons) == 0
			for _, r := range reasons {
				found = found || r.Code == c.code
			}
			if level != c.level || !found {
				t.Fatalf("expected level %d, got %d: %+v", c.level, level, reasons)
			}
		})
	}
}
