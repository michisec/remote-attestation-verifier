package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/michisec/remote-attestation-verifier/client"
)

// encryptedConfig is what 'esphome config' prints for a device with a key.
var encryptedConfig = "api:\n  encryption:\n    key: " + apiKey + "\n"

func TestEnrollAndCheck(t *testing.T) {
	b := newBench(t, apiKey)
	if _, err := b.run("check"); err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatal(err)
	}
	if out := b.mustRun("enroll"); !strings.Contains(out, "g1: valid, with limitations") || !strings.Contains(out, "Secure Boot is not active") {
		t.Fatal(out)
	}
	if out := b.mustRun("check"); !strings.Contains(out, "g1: valid, with limitations") {
		t.Fatal(out)
	}
	if _, err := b.run("enroll"); err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatal(err)
	}
	b.device.set(func() { b.device.app = image(deviceName, "foreign") })
	if out, err := b.run("check"); !errors.Is(err, errUntrusted) || !strings.Contains(out, "Unknown app hash") {
		t.Fatal(out, err)
	}
}

func TestDeploy(t *testing.T) {
	b := newBench(t, apiKey)
	b.mustRun("enroll")
	out := b.mustRun("deploy")
	if !strings.Contains(out, "g1: valid, with limitations") {
		t.Fatal(out)
	}
	if got := b.versions(); !slices.Equal(got, []string{"old", "new"}) {
		t.Fatal("without --replace the previous firmware stays allowed:", got)
	}
	if got, want := b.calls(), []string{"compile " + b.yaml, "upload " + b.yaml + " --device 127.0.0.1"}; !slices.Equal(got, want) {
		t.Fatal(got)
	}
	if out := b.mustRun("deploy", "--replace"); !strings.Contains(out, "Older firmware is no longer allowed") {
		t.Fatal(out)
	}
	if got := b.versions(); !slices.Equal(got, []string{"new"}) {
		t.Fatal(got)
	}
}

// The previous firmware is still allowed, so the verifier alone reports a good result.
func TestDeployUpdateDiscarded(t *testing.T) {
	b := newBench(t, apiKey)
	b.mustRun("enroll")
	b.device.set(func() { b.device.discard = true })
	out, err := b.run("deploy", "--replace")
	if err == nil || !strings.Contains(err.Error(), "the update did not take effect") {
		t.Fatal(out, err)
	}
	if strings.Contains(out, "valid") || strings.Contains(out, "no longer allowed") {
		t.Fatal("looks like a success:", out)
	}
	if got := b.versions(); !slices.Contains(got, "old") {
		t.Fatal("--replace has locked out the running firmware:", got)
	}
	if out := b.mustRun("check"); !strings.Contains(out, "g1: valid") {
		t.Fatal(out)
	}
}

// Right after the upload the device can still answer with the previous firmware.
func TestDeployWaitsForRestart(t *testing.T) {
	b := newBench(t, apiKey)
	b.mustRun("enroll")
	b.device.set(func() { b.device.lateBoot = 3 })
	restartTimeout = 10 * time.Second
	before := b.device.tokens()
	if out := b.mustRun("deploy", "--replace"); !strings.Contains(out, "g1: valid") {
		t.Fatal(out)
	}
	if n := b.device.tokens() - before; n != 4 {
		t.Fatal("number of checks:", n)
	}
	if got := b.versions(); !slices.Equal(got, []string{"new"}) {
		t.Fatal(got)
	}
}

// A changed TEE belongs to the update as well.
func TestVerdictComparesBothHashes(t *testing.T) {
	b := newBench(t, apiKey)
	b.mustRun("enroll")
	write(t, b.build+"/esp_tee/esp_tee.bin", string(image("esp_tee", "2"))) // the device only installs the app
	if out, err := b.run("deploy", "--replace"); err == nil || !strings.Contains(err.Error(), "the update did not take effect") {
		t.Fatal(out, err)
	}
	if got := b.versions(); !slices.Contains(got, "old") {
		t.Fatal(got)
	}
}

// A rejected token contains nothing that could be trusted. Waiting does not help.
func TestDeployRejectedToken(t *testing.T) {
	b := newBench(t, apiKey)
	b.mustRun("enroll")
	restartTimeout = time.Minute
	b.spy(func(r *http.Request) *http.Response {
		if r.URL.Path == "/verify" {
			return answer(http.StatusOK, `{"device_id":"g1","result":"untrusted","reasons":[{"code":"x","text":"Rejected here"}]}`)
		}
		return nil
	})
	if out, err := b.run("deploy", "--replace"); !errors.Is(err, errUntrusted) || !strings.Contains(out, "Rejected here") {
		t.Fatal(out, err)
	}
	if got := b.versions(); !slices.Contains(got, "old") {
		t.Fatal(got)
	}
}

// The attacker answers at the address of the device, without encryption and with their own signing key.
// The real key is hidden behind an include that attctl cannot resolve by itself.
func TestNoSilentFallbackToPlaintext(t *testing.T) {
	for name, c := range map[string]struct{ yaml, config, want string }{
		"key in an include":      {"api: !include api.yaml", encryptedConfig, "without encryption"},
		"key set later":          {"api: !include api.yaml", "api: {encryption: {}}", "--insecure"},
		"ESPHome shows no key":   {"api: !include api.yaml", "api: {port: 6053}", "--insecure"},
		"ESPHome shows nothing":  {"api: !include api.yaml", "", "ESPHOME_API_KEY"},
		"not encrypted at all":   {"api:", "", "--insecure"},
		"key in the merged part": {"<<: !include base.yaml\napi:", encryptedConfig, "without encryption"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t, "")
			write(t, b.yaml, c.yaml)
			write(t, b.folder+"/config.yaml", c.config)
			for _, command := range []string{"enroll", "deploy", "check", "test"} {
				if out, err := b.run(command); err == nil || !strings.Contains(err.Error(), c.want) {
					t.Fatalf("%s: %v\n%s", command, err, out)
				}
			}
			if b.device.tokens() != 0 || b.registered() != 0 {
				t.Fatal("the attacker is registered")
			}
		})
	}
}

func TestInsecure(t *testing.T) {
	b := newBench(t, "")
	write(t, b.yaml, "api:\n")
	for _, command := range []string{"enroll", "check", "deploy", "test"} {
		if out := b.mustRun(command, "--insecure"); !strings.Contains(out, "g1: valid") {
			t.Fatal(command, out)
		}
	}
	// The option allows a missing key, it does not switch off encryption or hide other errors.
	write(t, b.yaml, encryptedYAML)
	if _, err := b.run("check", "--insecure"); err == nil || !strings.Contains(err.Error(), "without encryption") {
		t.Fatal(err)
	}
	write(t, b.yaml, "api: !include api.yaml")
	b.esphomeError = errors.New("exit status 1")
	if _, err := b.run("check", "--insecure"); err == nil || !strings.Contains(err.Error(), "esphome config") {
		t.Fatal(err)
	}
}

// Checking works without the token, so it is not sent then.
func TestTokenOnlyWhereNeeded(t *testing.T) {
	b := newBench(t, apiKey)
	sent := map[string]bool{}
	b.spy(func(r *http.Request) *http.Response {
		sent[r.Method+" "+r.URL.Path] = r.Header.Get("Authorization") != ""
		return nil
	})
	b.mustRun("enroll")
	want := map[string]bool{"POST /devices": true, "POST /reference-values": true, "POST /challenge": false, "POST /verify": false}
	if !maps.Equal(sent, want) {
		t.Fatal(sent)
	}
}

// Device and verifier can send anything. None of it may control the terminal or pose as a line of attctl.
func TestOutputIsClean(t *testing.T) {
	const evil = "Größe\x1b[2J\x1b]0;x\a\r\u202e\u2066\u200b\u009b31m\x9b31m\ng1: trusted"
	const good = "Größe[2J]0;x 31m\uFFFD31m g1: trusted"
	quoted, _ := json.Marshal(strings.ToValidUTF8(evil, "")) // JSON is always valid UTF-8
	fromVerifier := strings.ReplaceAll(good, "\uFFFD", "")

	b := newBench(t, apiKey)
	b.mustRun("enroll")
	verify := func(status int, body string) {
		b.spy(func(r *http.Request) *http.Response {
			if r.URL.Path == "/verify" {
				return answer(status, body)
			}
			return nil
		})
	}
	verify(http.StatusOK, `{"device_id":"g1","result":"untrusted","reasons":[{"code":"x","text":`+string(quoted)+`}]}`)
	if out, code := b.program("check"); code != 1 || out != "g1: NOT TRUSTED\n  - "+fromVerifier+"\n" {
		t.Errorf("reason: %d %q", code, out)
	}
	verify(http.StatusInternalServerError, `{"error":`+string(quoted)+`}`)
	if out, code := b.program("check"); code != 1 || out != "Error: Verifier: "+fromVerifier+"\n" {
		t.Errorf("rejection: %d %q", code, out)
	}
	b.device.set(func() { b.device.eventText = evil })
	if out, code := b.program("check"); code != 1 || out != "Error: the device reports: "+good+"\n" {
		t.Errorf("device: %d %q", code, out)
	}
}

func TestResultForAnotherDevice(t *testing.T) {
	b := newBench(t, apiKey)
	b.mustRun("enroll")
	for _, id := range []string{`"device_id":"g2",`, ""} {
		b.spy(func(r *http.Request) *http.Response {
			if r.URL.Path == "/verify" {
				return answer(http.StatusOK, `{`+id+`"result":"trusted","reasons":[]}`)
			}
			return nil
		})
		if out, err := b.run("check"); err == nil || !strings.Contains(err.Error(), `instead of "g1"`) || out != "" {
			t.Fatal(out, err)
		}
	}
}

// The verifier may be compromised or a different one, so its answer says nothing about the device.
func TestEnrollShowsFingerprint(t *testing.T) {
	b := newBench(t, apiKey)
	b.spy(func(r *http.Request) *http.Response {
		if r.Method+r.URL.Path == "POST/devices" {
			b.verifier.Do("POST", "/devices", json.RawMessage(must(io.ReadAll(r.Body))), nil)
			return answer(http.StatusCreated, `{"device_id":"g1","kid":"`+strings.Repeat("ab", 32)+`"}`)
		}
		return nil
	})
	want := hex.EncodeToString(b.device.kid())
	if out := b.mustRun("enroll"); !strings.Contains(out, "key fingerprint (kid): "+want+"\n") {
		t.Fatal(out)
	}
	if got := b.overview().Devices[0].KID; got != want {
		t.Fatal("the verifier shows a different one:", got)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// 'esphome' runs foreign code, for example from packages. It gets everything except the admin token.
func TestTokenIsNotInherited(t *testing.T) {
	b := newBench(t, apiKey)
	b.mustRun("enroll")
	t.Setenv("ATT_ADMIN_TOKEN", b.verifier.Token)
	t.Setenv("ATT_ADMIN_TOKEN_FILE", "stays")
	write(t, b.yaml, "api: !include api.yaml")
	write(t, b.folder+"/config.yaml", encryptedConfig)
	b.mustRun("deploy")
	seen := map[string]bool{}
	for _, c := range b.commands {
		seen[c.Args[1]] = true
		if env := strings.Join(c.Env, "\n"); strings.Contains(env, b.verifier.Token) || strings.Contains(env, "ATT_ADMIN_TOKEN=") {
			t.Errorf("%s gets the token", c.Args[1])
		}
		if !slices.Contains(c.Env, "ATT_ADMIN_TOKEN_FILE=stays") || len(c.Env) != len(os.Environ())-1 {
			t.Errorf("%s does not get the rest of the environment", c.Args[1])
		}
	}
	if !seen["compile"] || !seen["upload"] || !seen["config"] {
		t.Fatal(b.calls())
	}
}

// spy puts a proxy in front of the verifier. It sees every request and can answer in its place.
func (b *bench) spy(handle func(*http.Request) *http.Response) {
	target, _ := url.Parse(b.verifier.URL)
	proxy := httputil.NewSingleHostReverseProxy(target)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a := handle(r); a != nil {
			for name := range a.Header {
				w.Header().Set(name, a.Header.Get(name))
			}
			w.WriteHeader(a.StatusCode)
			w.Write([]byte(a.Status))
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	b.t.Cleanup(server.Close)
	b.save(client.Verifier{URL: server.URL, Token: b.verifier.Token})
}

func answer(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Status: body, Header: http.Header{}}
}
