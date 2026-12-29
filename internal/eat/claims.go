package eat

import (
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
)

var ErrProfile = errors.New("eat_profile does not match the registered key")

type Result uint8

const (
	Success Result = 1 + iota
	Fail
	NotRun
	Absent
)

func (r Result) String() string {
	return [...]string{"", "success", "fail", "not-run", "absent"}[r]
}

// CheckNames are the runtime checks in the order of the profile.
var CheckNames = [...]string{"iram", "mmu", "tasks", "vtables"}

type Claims struct {
	Nonce           []byte
	UEID            []byte
	OEMID           []byte
	OEMBoot         bool
	DebugStatus     uint8
	BootSeed        []byte
	AppHash         []byte
	TEEHash         []byte
	Checks          [len(CheckNames)]Result
	FlashEncryption bool
	SecureVersion   uint16
	Counter         uint32
	Violations      map[string]uint32
	Chain           []byte
}

const componentContentFormat = 295 // application/measured-component+cbor

// measuredComponent has the format of RFC 10013. Version, authorities and flags are not part of the profile,
// so the decoder rejects them.
type measuredComponent struct {
	ID struct {
		_    struct{} `cbor:",toarray"`
		Name string
	} `cbor:"1,keyasint"`
	Digest struct {
		_     struct{} `cbor:",toarray"`
		Alg   int
		Value cbor.ByteString // unlike []byte, does not accept arrays
	} `cbor:"2,keyasint"`
}

// claimReader collects the first error, so parseClaims stays readable.
type claimReader struct {
	raw map[any]cbor.RawMessage
	err error
}

func (r *claimReader) read(key int64, name string, out any) {
	if r.err != nil {
		return
	}
	raw, ok := r.raw[key]
	if !ok {
		r.err = fmt.Errorf("required claim %s is missing", name)
	} else if raw[0] == 0xf6 || raw[0] == 0xf7 { // null/undefined would leave out unchanged
		r.err = fmt.Errorf("claim %s is empty", name)
	} else if err := decoder.Unmarshal(raw, out); err != nil {
		r.err = fmt.Errorf("claim %s is invalid: %w", name, err)
	}
}

func (r *claimReader) bytes(key int64, name string, size int, out *[]byte) {
	r.anyBytes(key, name, out)
	if r.err == nil && len(*out) != size {
		r.err = fmt.Errorf("claim %s does not have %d bytes", name, size)
	}
}

func (r *claimReader) anyBytes(key int64, name string, out *[]byte) {
	var value cbor.ByteString
	r.read(key, name, &value)
	*out = []byte(value)
}

// ValidUEID only checks the length. For the verifier the content is opaque, and it must accept every type
// (RFC 9711, section 4.2.1.2).
func ValidUEID(ueid []byte) bool { return len(ueid) >= 7 && len(ueid) <= 33 }

func parseClaims(payload []byte, profile Profile) (*Claims, error) {
	if err := CheckEncoding(payload); err != nil {
		return nil, err
	}
	r := claimReader{}
	if err := claimsDecoder.Unmarshal(payload, &r.raw); err != nil {
		return nil, fmt.Errorf("claims set is invalid: %w", err)
	}

	var uri string
	r.read(265, "eat_profile", &uri)
	if r.err == nil && uri != profile.URI {
		return nil, ErrProfile
	}

	// The profile does not use iat, but RFC 9711, section 4.3.1 forbids ignoring one that is a floating-point number.
	if iat, ok := r.raw[int64(6)]; ok && iat[0]>>5 > 1 {
		return nil, errors.New("claim iat is not an integer")
	}

	c := &Claims{}
	r.bytes(10, "eat_nonce", 32, &c.Nonce)
	r.anyBytes(256, "ueid", &c.UEID)
	r.bytes(258, "oemid", 16, &c.OEMID)
	r.read(262, "oemboot", &c.OEMBoot)
	r.read(263, "dbgstat", &c.DebugStatus)
	r.bytes(268, "bootseed", 16, &c.BootSeed)
	r.read(-70001, "flash-encryption", &c.FlashEncryption)
	r.read(-70002, "secure-version", &c.SecureVersion)
	r.read(-70003, "measurement-counter", &c.Counter)
	r.read(-70004, "violations", &c.Violations)
	r.bytes(-70005, "measurement-log", 32, &c.Chain)

	var measurements [][]cbor.RawMessage
	r.read(273, "measurements", &measurements)
	var results []cbor.RawMessage
	r.read(274, "measres", &results)
	if r.err != nil {
		return nil, r.err
	}
	if !ValidUEID(c.UEID) {
		return nil, errors.New("claim ueid does not have 7 to 33 bytes")
	}
	if c.DebugStatus > 4 {
		return nil, errors.New("claim dbgstat is invalid")
	}
	if len(measurements) != 2 {
		return nil, errors.New("claim measurements must contain exactly app and TEE")
	}
	var err error
	if c.AppHash, err = parseMeasurement(measurements[0], "app"); err != nil {
		return nil, err
	}
	if c.TEEHash, err = parseMeasurement(measurements[1], "tee"); err != nil {
		return nil, err
	}
	if err := parseResults(results, &c.Checks); err != nil {
		return nil, err
	}
	return c, nil
}

func parseMeasurement(entry []cbor.RawMessage, name string) ([]byte, error) {
	fail := func(err error) ([]byte, error) { return nil, fmt.Errorf("measurement %s is invalid: %w", name, err) }
	if len(entry) != 2 {
		return fail(errors.New("wrong length"))
	}
	var format int
	var text cbor.ByteString
	if err := errors.Join(decoder.Unmarshal(entry[0], &format), decoder.Unmarshal(entry[1], &text)); err != nil {
		return fail(err)
	}
	if format != componentContentFormat {
		return fail(errors.New("not a measured component"))
	}
	body := []byte(text)
	if err := CheckEncoding(body); err != nil {
		return fail(err)
	}
	var component measuredComponent
	if err := decoder.Unmarshal(body, &component); err != nil {
		return fail(err)
	}
	digest := component.Digest
	if component.ID.Name != name || digest.Alg != 1 || len(digest.Value) != 32 {
		return fail(errors.New("content does not match the profile"))
	}
	return []byte(digest.Value), nil
}

func parseResults(groups []cbor.RawMessage, out *[len(CheckNames)]Result) error {
	bad := errors.New("claim measres does not match the profile")
	var group struct {
		_       struct{} `cbor:",toarray"`
		System  string
		Results []struct {
			_      struct{} `cbor:",toarray"`
			Name   string
			Result Result
		}
	}
	if len(groups) != 1 || decoder.Unmarshal(groups[0], &group) != nil || group.System != "esphome-tee" ||
		len(group.Results) != len(CheckNames) {
		return bad
	}
	for i, r := range group.Results {
		if r.Name != CheckNames[i] || r.Result < Success || r.Result > Absent {
			return bad
		}
		out[i] = r.Result
	}
	return nil
}
