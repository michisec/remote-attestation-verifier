package device

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"

	"github.com/fxamacker/cbor/v2"
)

// Registration is the content of POST /devices.
type Registration struct {
	DeviceID   string `json:"device_id"`
	UEID       string `json:"ueid"`
	OEMID      string `json:"oemid"`
	PublicKey  string `json:"public_key"`
	Profile    string `json:"profile"`
	SecureBoot bool   `json:"secure_boot"`
	Replace    bool   `json:"replace"`
}

// ParseIdentity converts the identity from the TEE: [profile, COSE_Key, ueid, oemid]
func ParseIdentity(data []byte) (*Registration, error) {
	var identity struct {
		_       struct{} `cbor:",toarray"`
		Profile string
		Key     map[int]cbor.RawMessage
		UEID    []byte
		OEMID   []byte
	}
	if err := cbor.Unmarshal(data, &identity); err != nil {
		return nil, err
	}
	public, err := parseKey(identity.Key)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, err
	}
	return &Registration{
		Profile: identity.Profile, UEID: hex.EncodeToString(identity.UEID), OEMID: hex.EncodeToString(identity.OEMID),
		PublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}, nil
}

func parseKey(key map[int]cbor.RawMessage) (crypto.PublicKey, error) {
	var kind int
	if err := cbor.Unmarshal(key[1], &kind); err != nil {
		return nil, errors.New("COSE_Key without key type")
	}
	number := func(label int) []byte {
		var b []byte
		_ = cbor.Unmarshal(key[label], &b)
		return b
	}
	switch kind {
	case 2: // EC2
		var curve int
		if err := cbor.Unmarshal(key[-1], &curve); err != nil || curve != 1 {
			return nil, errors.New("the curve of the key is not P-256")
		}
		x, y := number(-2), number(-3)
		if len(x) != 32 || len(y) != 32 {
			return nil, errors.New("P-256 key with wrong length")
		}
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	case 3: // RSA
		e := new(big.Int).SetBytes(number(-2))
		if !e.IsInt64() || e.Int64() > 1<<31-1 {
			return nil, errors.New("RSA exponent is too large")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(number(-1)), E: int(e.Int64())}, nil
	}
	return nil, errors.New("unknown key type")
}
