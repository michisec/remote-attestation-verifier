// Package client connects device and verifier: enroll, register firmware, check.
// attctl and the dashboard use the same code.
package client

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/michisec/remote-attestation-verifier/device"
	"github.com/michisec/remote-attestation-verifier/esphome"
	"github.com/michisec/remote-attestation-verifier/internal/eat"
)

// Actions and events of the attestation component, see components/attestation/attestation.cpp.
const (
	actionIdentity = "attestation_identity"
	eventIdentity  = "esphome.attestation_identity"
	actionAttest   = "attest"
	eventToken     = "esphome.attestation_token"
	answerTimeout  = 30 * time.Second
)

// Verifier is a running verifier. Token is only needed for registering.
type Verifier struct{ URL, Token string }

type Error struct {
	Status int
	Text   string
}

func (e *Error) Error() string { return "Verifier: " + e.Text }

// needsToken lists the calls that change something. The token goes nowhere else.
func needsToken(method, path string) bool {
	return path == "/reference-values" || path == "/reference-values/from-device" ||
		path == "/devices" && method == http.MethodPost
}

func (v Verifier) Do(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		content, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(content)
	}
	request, err := http.NewRequest(method, strings.TrimRight(v.URL, "/")+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	if v.Token != "" && needsToken(method, path) {
		request.Header.Set("Authorization", "Bearer "+v.Token)
	}
	// Go would send the token along on a redirect, even from https to http on the same host.
	response, err := (&http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}).Do(request)
	if err != nil {
		return fmt.Errorf("verifier cannot be reached: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 && response.StatusCode < 400 {
		return fmt.Errorf("%s redirects to %q. Redirects are not followed, please use the final address", v.URL, response.Header.Get("Location"))
	}
	answer, err := io.ReadAll(io.LimitReader(response.Body, 8<<20))
	if err != nil {
		return err
	}
	if response.StatusCode >= 300 {
		var failure struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(answer, &failure) != nil || failure.Error == "" {
			return fmt.Errorf("no verifier answers at %s (HTTP %d)", v.URL, response.StatusCode)
		}
		return &Error{response.StatusCode, failure.Error}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(answer, out)
}

func (v Verifier) CheckToken() error {
	// An empty request fails because of the missing fields, but only after the token has been checked.
	err := v.Do(http.MethodPost, "/devices", map[string]any{}, nil)
	var refused *Error
	if err != nil && !errors.As(err, &refused) {
		return err
	}
	if refused != nil && refused.Status != http.StatusBadRequest {
		return err
	}
	// Any web server can answer with some status. Only a verifier names the missing fields.
	for _, field := range []string{"device_id", "ueid", "oemid", "secure_boot"} {
		if refused == nil || !strings.Contains(refused.Text, field) {
			return fmt.Errorf("no verifier answers at %s", v.URL)
		}
	}
	return nil
}

// Enroll asks the device for its identity and registers it. It returns the fingerprint (kid) of the key,
// computed here from what the device sent and not taken from the answer of the verifier.
func (v Verifier) Enroll(c *esphome.Client, secureBoot, replace bool) (kid string, err error) {
	data, err := c.Call(actionIdentity, eventIdentity, answerTimeout)
	if err != nil {
		return "", err
	}
	identity, err := base64.StdEncoding.DecodeString(data["identity"])
	if err != nil {
		return "", err
	}
	registration, err := device.ParseIdentity(identity)
	if err != nil {
		return "", err
	}
	key, err := eat.NewKey(registration.PublicKey, registration.Profile)
	if err != nil {
		return "", err
	}
	registration.DeviceID, registration.SecureBoot, registration.Replace = c.Name, secureBoot, replace
	return hex.EncodeToString(key.KID), v.Do(http.MethodPost, "/devices", registration, nil)
}

func (v Verifier) PutFirmware(f *device.Firmware) error {
	return v.Do(http.MethodPost, "/reference-values", f, nil)
}

// LearnFirmware allows what the registered device runs right now, without a firmware file.
func (v Verifier) LearnFirmware(c *esphome.Client) error {
	identity, err := c.Call(actionIdentity, eventIdentity, answerTimeout)
	if err != nil {
		return err
	}
	// Missing without runtime checks and with older firmware. The verifier knows which of both it is.
	interval, _ := strconv.ParseInt(identity["interval_max"], 10, 64)
	token, err := v.attest(c)
	if err != nil {
		return err
	}
	return v.Do(http.MethodPost, "/reference-values/from-device", map[string]any{
		"device_id": c.Name, "token": token, "version": c.Version, "interval_max": interval}, nil)
}

func (v Verifier) attest(c *esphome.Client) (string, error) {
	var challenge struct {
		Nonce string `json:"nonce"`
	}
	if err := v.Do(http.MethodPost, "/challenge", map[string]string{"device_id": c.Name}, &challenge); err != nil {
		return "", err
	}
	data, err := c.Call(actionAttest, eventToken, answerTimeout, challenge.Nonce)
	if err != nil {
		return "", err
	}
	return data["token"], nil
}

type Verdict struct {
	DeviceID string `json:"device_id"`
	Result   string `json:"result"`
	Version  string `json:"version"`
	// What the device measured. Empty if the token was rejected, because then nothing in it counts.
	AppHash string `json:"app_hash"`
	TEEHash string `json:"tee_hash"`
	Reasons []struct {
		Code string `json:"code"`
		Text string `json:"text"`
	} `json:"reasons"`
}

func (v *Verdict) Runs(f *device.Firmware) bool {
	return v.AppHash != "" && v.AppHash == f.AppHash && v.TEEHash == f.TEEHash
}

func (v Verifier) Check(c *esphome.Client) (*Verdict, error) {
	token, err := v.attest(c)
	if err != nil {
		return nil, err
	}
	var verdict Verdict
	if err := v.Do(http.MethodPost, "/verify", map[string]string{"device_id": c.Name, "token": token}, &verdict); err != nil {
		return nil, err
	}
	if verdict.DeviceID != c.Name {
		return nil, fmt.Errorf("the verifier sent a result for %q instead of %q", verdict.DeviceID, c.Name)
	}
	return &verdict, nil
}
