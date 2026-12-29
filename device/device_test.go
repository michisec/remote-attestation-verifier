package device

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"reflect"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func image(segment int, hashed byte) []byte {
	head := make([]byte, 24)
	head[0], head[1], head[23] = 0xE9, 1, hashed
	data := binary.LittleEndian.AppendUint32(append(head, 0x20, 0, 0, 0x42), uint32(segment))
	data = append(data, bytes.Repeat([]byte{7}, segment)...)
	for len(data)%16 != 0 {
		data = append(data, 0)
	}
	if hashed == 1 {
		sum := sha256.Sum256(data)
		data = append(data, sum[:]...)
	}
	return data
}

func TestImageHash(t *testing.T) {
	for _, hashed := range []byte{0, 1} {
		img := image(200, hashed)
		sum := sha256.Sum256(img)
		for _, tail := range [][]byte{nil, bytes.Repeat([]byte{0xFF}, 5000)} { // the trailer does not count
			got, err := imageHash(append(bytes.Clone(img), tail...))
			if err != nil || got != hex.EncodeToString(sum[:]) {
				t.Fatal(got, err)
			}
		}
		if _, err := imageHash(img[:len(img)-1]); err == nil {
			t.Fatal("accepted a truncated image")
		}
	}
	huge := image(200, 1)
	binary.LittleEndian.PutUint32(huge[28:], 0xFFFFFFFF)
	for _, bad := range [][]byte{nil, huge, bytes.Repeat([]byte{1}, 100)} {
		if _, err := imageHash(bad); err == nil {
			t.Fatal("accepted a broken image")
		}
	}
}

func TestIdentityNeedsP256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for curve, valid := range map[any]bool{1: true, 2: false, 8: false, "P-256": false, nil: false} {
		cose := map[int]any{1: 2, -2: point[1:33], -3: point[33:]}
		if curve != nil {
			cose[-1] = curve
		}
		identity, err := cbor.Marshal([]any{"profile", cose, make([]byte, 33), make([]byte, 16)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseIdentity(identity); (err == nil) != valid {
			t.Errorf("curve %v: %v", curve, err)
		}
	}
}

func FuzzImageAndIdentity(f *testing.F) {
	f.Add(image(100, 1))
	f.Fuzz(func(t *testing.T, data []byte) {
		imageHash(data)
		ParseIdentity(data)
	})
}

// Files from the real build, if present. All three ways must give the same result.
// They come from the firmware repository, next to this one unless ATT_ESPHOME_REPO says otherwise.
func TestRealBuild(t *testing.T) {
	repo := os.Getenv("ATT_ESPHOME_REPO")
	if repo == "" {
		repo = "../../remote-attestation-for-esphome"
	}
	build := repo + "/examples/.esphome/build/attestation-demo/build/"
	read := func(name string) []byte {
		data, err := os.ReadFile(build + name)
		if err != nil {
			t.Skip("example is not built")
		}
		return data
	}
	want, err := Parse(read("attestation-demo.bin"), read("esp_tee/esp_tee.bin"))
	if err != nil || want.DeviceID != "attestation-demo" || len(want.RequiredChecks) != 4 || want.IntervalMax != 120 {
		t.Fatal(want, err)
	}
	for _, name := range []string{"firmware.ota.bin", "firmware.factory.bin"} {
		if got, err := ParseFile(read(name)); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(name, got, err)
		}
	}
}

func FuzzParseFile(f *testing.F) {
	f.Add(image(100, 1))
	f.Fuzz(func(t *testing.T, data []byte) { ParseFile(data) })
}
