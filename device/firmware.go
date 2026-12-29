// Package device reads from firmware files and from the device what the verifier needs.
package device

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/michisec/remote-attestation-verifier/internal/eat"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

// Firmware is the content of POST /reference-values.
type Firmware struct {
	DeviceID       string   `json:"device_id"`
	AppHash        string   `json:"app_hash"`
	TEEHash        string   `json:"tee_hash"`
	Version        string   `json:"version"`
	RequiredChecks []string `json:"required_checks"`
	IntervalMax    int64    `json:"interval_max"`
	KeyStorage     string   `json:"key_storage"`
	Replace        bool     `json:"replace"`
}

var (
	errNoTEE    = errors.New("no attestation in this file. Build the firmware with “attestation:” and upload firmware.ota.bin or firmware.factory.bin")
	errOldBuild = errors.New("the firmware was built with an older version of attestation, please build it again")
)

// ParseFile reads firmware.ota.bin or firmware.factory.bin.
func ParseFile(data []byte) (*Firmware, error) {
	if app, tee, ok := splitFactory(data); ok {
		return Parse(app, tee)
	}
	tee, err := bundledTEE(data)
	if err != nil {
		return nil, err
	}
	return Parse(data, tee)
}

// Parse computes the values from app and TEE image. Trailers behind the images do not count.
func Parse(app, tee []byte) (*Firmware, error) {
	const (
		descriptorAt = 0x20  // esp_app_desc_t behind image and segment header
		policyAt     = 0x120 // att_policy_t behind the description, see att_policy.h
	)
	appHash, err := imageHash(app)
	if err != nil {
		return nil, fmt.Errorf("app: %w", err)
	}
	teeHash, err := imageHash(tee)
	if err != nil {
		return nil, fmt.Errorf("TEE: %w", err)
	}
	if len(app) < policyAt+8 || binary.LittleEndian.Uint32(app[descriptorAt:]) != 0xABCD5432 {
		return nil, errors.New("app without ESP-IDF description")
	}
	f := &Firmware{AppHash: appHash, TEEHash: teeHash, RequiredChecks: []string{}, KeyStorage: policy.KeyStorageDevelopment,
		Version: text(app[descriptorAt+16 : descriptorAt+48]), DeviceID: text(app[descriptorAt+48 : descriptorAt+80])}
	if string(app[policyAt:policyAt+4]) != "ATTP" {
		return f, nil // runtime checks are deselected
	}
	// Behind the policy is what the verifier should require (REFERENCE in build_policy.py).
	at := policyAt + uint64(binary.LittleEndian.Uint32(app[policyAt+4:]))
	if at+16 > uint64(len(app)) || string(app[at:at+4]) != "ATTR" {
		return nil, errOldBuild
	}
	field := func(i uint64) uint32 { return binary.LittleEndian.Uint32(app[at+4*i:]) }
	checks, interval, flags := field(1), field(2), field(3)
	if checks == 0 || checks >= 1<<len(eat.CheckNames) || interval == 0 || interval > policy.MaxIntervalSeconds || flags > 1 {
		return nil, errOldBuild
	}
	for i, name := range eat.CheckNames {
		if checks>>i&1 == 1 {
			f.RequiredChecks = append(f.RequiredChecks, name)
		}
	}
	f.IntervalMax = int64(interval)
	if flags&1 == 1 {
		f.KeyStorage = policy.KeyStorageRelease
	}
	return f, nil
}

func text(field []byte) string {
	s, _, _ := bytes.Cut(field, []byte{0})
	return string(s)
}

// splitFactory recognizes a complete flash image by its partition table.
func splitFactory(data []byte) (app, tee []byte, ok bool) {
	const table, entry = 0x8000, 32
	parts := map[string][]byte{}
	for at := table; at+entry <= len(data) && at < table+0xC00; at += entry {
		e := data[at : at+entry]
		if e[0] != 0xAA || e[1] != 0x50 {
			break
		}
		offset, size := uint64(binary.LittleEndian.Uint32(e[4:])), uint64(binary.LittleEndian.Uint32(e[8:]))
		if offset < uint64(len(data)) {
			parts[text(e[12:28])] = data[offset:min(offset+size, uint64(len(data)))]
		}
	}
	app, tee = parts["app0"], parts["tee_0"]
	return app, tee, app != nil && tee != nil
}

// bundledTEE finds the TEE that bundle_tee.py appends to the app (att_bundle_header_t).
func bundledTEE(data []byte) ([]byte, error) {
	const align, header = 0x10000, 64
	end, err := imageEnd(data)
	if err != nil {
		return nil, errors.New("this is not an ESPHome firmware file")
	}
	// The header ends at the first suitable 64 KB boundary, with Secure Boot there is a 4 KB block before it.
	for boundary := (end + header + align - 1) / align * align; boundary <= len(data) && boundary <= end+2*align; boundary += align {
		h := data[boundary-header:]
		if string(h[:4]) != "ATTB" {
			continue
		}
		offset, size := uint64(binary.LittleEndian.Uint32(h[8:])), uint64(binary.LittleEndian.Uint32(h[12:]))
		if offset == 0 || offset+size > uint64(len(data)) {
			return nil, errNoTEE
		}
		return data[offset : offset+size], nil
	}
	return nil, errNoTEE
}

// imageHash is SHA-256 over the image including the appended hash, without signature and trailer. The TEE measures the same way.
func imageHash(data []byte) (string, error) {
	end, err := imageEnd(data)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data[:end])
	return hex.EncodeToString(sum[:]), nil
}

func imageEnd(data []byte) (int, error) {
	const headerSize = 24
	if len(data) < 80 || data[0] != 0xE9 {
		return 0, errors.New("not an ESP image")
	}
	pos := uint64(headerSize)
	for range data[1] { // segments: address, length, content
		if pos+8 > uint64(len(data)) {
			return 0, errors.New("image is truncated")
		}
		pos += 8 + uint64(binary.LittleEndian.Uint32(data[pos+4:]))
	}
	pos = (pos | 15) + 1 // the checksum is in the last byte of a 16-byte block
	if data[23] == 1 {
		pos += sha256.Size
	}
	if pos > uint64(len(data)) {
		return 0, errors.New("image is truncated")
	}
	return int(pos), nil
}
