package eat

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestVectors(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/token-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name      string `json:"name"`
		Valid     bool   `json:"valid"`
		Error     string `json:"error"`
		Profile   string `json:"profile"`
		PublicKey string `json:"public_key"`
		Token     string `json:"token"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) == 0 {
		t.Fatal("no vectors", err)
	}
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			key, err := NewKey(v.PublicKey, v.Profile)
			if err != nil {
				t.Fatal(err)
			}
			token, err := ParseToken(unhex(t, v.Token))
			if err == nil {
				_, err = token.Verify(key)
			}
			if v.Valid != (v.Error == "") {
				t.Fatal("the vector must be either valid or name an error")
			}
			if (err == nil) != v.Valid || err != nil && !strings.Contains(err.Error(), v.Error) {
				t.Fatalf("expected %q, got: %v", v.Error, err)
			}
		})
	}
}

// RFC 9711, section 4.3.1: every recipient must treat a floating-point iat as an error.
func TestIssuedAt(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/token-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct{ Name, Payload string }
	if err := json.Unmarshal(raw, &vectors); err != nil || vectors[0].Name != "es256" {
		t.Fatal("the first vector must be es256", err)
	}
	payload := unhex(t, vectors[0].Payload)
	for value, valid := range map[string]bool{
		"1a6774a000": true, "20": true, // integers, ignored like other claims that the profile does not use
		"f93e00": false, "fb41d9dd2800200000": false, "c1f93e00": false, "f6": false, "6131": false,
	} {
		// The payload is a map with 14 claims, the new one makes it 15.
		withIat := append([]byte{payload[0] + 1, 0x06}, unhex(t, value)...)
		_, err := parseClaims(append(withIat, payload[1:]...), profiles[0])
		if (err == nil) != valid || err != nil && !strings.Contains(err.Error(), "iat") {
			t.Errorf("iat %s: %v", value, err)
		}
	}
}

// Examples from RFC 8949, appendix A, and variations of them.
func TestCheckEncoding(t *testing.T) {
	good := []string{"00", "17", "1818", "1903e8", "1b000000e8d4a51000", "3863", "f90000", "f93e00", "fb3ff199999999999a",
		"fa47c35000", "f97e00", "f4", "f6", "f8ff", "4401020304", "6449455446", "80", "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
		"a26161016162820203", "c11a514b67b0"}
	bad := []string{"", "1817", "190018", "1a00000100", "1b0000000000000001", "5803010203", "9f01ff", "bf6101f5ff", "5f4101ff", "7f6161ff",
		"fb3ff8000000000000", "fa3fc00000", "fa7fc00000", "f818", "1c", "ff", "42", "8201", "a1", "0000", "c1",
		"bbffffffffffffffff", "9bffffffffffffffff", "5bffffffffffffffff"}
	for _, h := range good {
		if err := CheckEncoding(unhex(t, h)); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
	for _, h := range bad {
		if CheckEncoding(unhex(t, h)) == nil {
			t.Errorf("%s was accepted", h)
		}
	}
	deep := make([]byte, 100)
	for i := range deep {
		deep[i] = 0x81
	}
	if CheckEncoding(append(deep, 0)) == nil {
		t.Error("excessive nesting was accepted")
	}
}

func FuzzParseToken(f *testing.F) {
	f.Add([]byte{0x84, 0x40, 0xa0, 0x40, 0x40})
	f.Fuzz(func(_ *testing.T, data []byte) {
		ParseToken(data)
		parseClaims(data, profiles[0])
	})
}
