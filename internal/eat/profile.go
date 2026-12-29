package eat

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

const uriBase = "https://github.com/michisec/remote-attestation-verifier/eat-profile/"

// Profile defines algorithm and key type. Both are fixed per key from registration on
// and are never taken from the token.
type Profile struct {
	URI string
	Alg cose.Algorithm
	// coseKey checks the key and returns the required parameters for the thumbprint.
	coseKey func(crypto.PublicKey) (map[int]any, error)
}

var profiles = []Profile{
	{URI: uriBase + "es256-v1", Alg: cose.AlgorithmES256, coseKey: p256Key},
	{URI: uriBase + "ps256-v1", Alg: cose.AlgorithmPS256, coseKey: rsaKey},
}

func ProfileByURI(uri string) (Profile, bool) {
	for _, p := range profiles {
		if p.URI == uri {
			return p, true
		}
	}
	return Profile{}, false
}

func p256Key(pub crypto.PublicKey) (map[int]any, error) {
	key, ok := pub.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("the profile requires a P-256 key")
	}
	point, err := key.Bytes() // 0x04 || X || Y
	if err != nil {
		return nil, err
	}
	return map[int]any{1: 2, -1: 1, -2: point[1:33], -3: point[33:]}, nil
}

func rsaKey(pub crypto.PublicKey) (map[int]any, error) {
	key, ok := pub.(*rsa.PublicKey)
	if !ok || key.N.BitLen() < 2048 || key.N.BitLen() > 4096 {
		return nil, errors.New("the profile requires an RSA key with 2048 to 4096 bits")
	}
	return map[int]any{1: 3, -1: key.N.Bytes(), -2: big.NewInt(int64(key.E)).Bytes()}, nil
}

var deterministic = must(cbor.CoreDetEncOptions().EncMode())

type Key struct {
	KID     []byte // COSE Key Thumbprint with SHA-256 (RFC 9679)
	Profile Profile
	Public  crypto.PublicKey
}

func NewKey(publicPEM, profileURI string) (Key, error) {
	profile, ok := ProfileByURI(profileURI)
	if !ok {
		return Key{}, errors.New("unknown EAT profile")
	}
	block, rest := pem.Decode([]byte(publicPEM))
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		return Key{}, errors.New("not a public key in PEM format")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return Key{}, err
	}
	params, err := profile.coseKey(pub)
	if err != nil {
		return Key{}, err
	}
	encoded, err := deterministic.Marshal(params)
	if err != nil {
		return Key{}, err
	}
	kid := sha256.Sum256(encoded)
	return Key{KID: kid[:], Profile: profile, Public: pub}, nil
}
