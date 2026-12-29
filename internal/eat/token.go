package eat

import (
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

const maxTokenSize = 8192

var (
	ErrAlgorithm = errors.New("algorithm does not match the registered key")
	ErrSignature = errors.New("invalid signature")
)

// decoder reads everything the profile defines. Tags are forbidden there. Only unknown claims
// may contain some, so claimsDecoder reads the outer map.
var (
	decoder       = newDecoder(cbor.TagsForbidden)
	claimsDecoder = newDecoder(cbor.TagsAllowed)
)

func newDecoder(tags cbor.TagsMode) cbor.DecMode {
	return must(cbor.DecOptions{
		DupMapKey:         cbor.DupMapKeyEnforcedAPF,
		IndefLength:       cbor.IndefLengthForbidden,
		TagsMd:            tags,
		IntDec:            cbor.IntDecConvertSignedOrBigInt,
		ExtraReturnErrors: cbor.ExtraDecErrorUnknownField,
		MaxNestedLevels:   maxDepth,
	}.DecMode())
}

// Token is a decoded COSE_Sign1 that has not been verified yet.
type Token struct {
	KID []byte
	alg cose.Algorithm
	msg cose.UntaggedSign1Message
}

func ParseToken(raw []byte) (*Token, error) {
	if len(raw) > maxTokenSize {
		return nil, errors.New("token is too large")
	}
	if err := CheckEncoding(raw); err != nil {
		return nil, err
	}
	t := &Token{}
	if err := t.msg.UnmarshalCBOR(raw); err != nil {
		return nil, fmt.Errorf("not a COSE_Sign1 without tag: %w", err)
	}
	var protected []byte
	if err := decoder.Unmarshal(t.msg.Headers.RawProtected, &protected); err != nil {
		return nil, err
	}
	if err := CheckEncoding(protected); err != nil {
		return nil, fmt.Errorf("protected header: %w", err)
	}
	if len(t.msg.Headers.Protected) != 2 || len(t.msg.Headers.Unprotected) != 0 {
		return nil, errors.New("header must contain exactly alg and kid, both protected")
	}
	var err error
	if t.alg, err = t.msg.Headers.Protected.Algorithm(); err != nil {
		return nil, err
	}
	kid, ok := t.msg.Headers.Protected[cose.HeaderLabelKeyID].([]byte)
	if !ok || len(kid) != 32 {
		return nil, errors.New("kid is missing or invalid")
	}
	t.KID = kid
	return t, nil
}

// Verify checks the signature with the algorithm of the registered key and
// only then returns the claims.
func (t *Token) Verify(key Key) (*Claims, error) {
	if t.alg != key.Profile.Alg {
		return nil, ErrAlgorithm
	}
	verifier, err := cose.NewVerifier(key.Profile.Alg, key.Public)
	if err != nil {
		return nil, err
	}
	if err := t.msg.Verify(nil, verifier); err != nil {
		return nil, ErrSignature
	}
	return parseClaims(t.msg.Payload, key.Profile)
}
