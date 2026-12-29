// Package eat checks and decodes the tokens as described in docs/eat-profile/token.md.
package eat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/fxamacker/cbor/v2"
)

const maxDepth = 16

var shortFloat = must(cbor.EncOptions{ShortestFloat: cbor.ShortestFloat16}.EncMode())

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// CheckEncoding requires exactly one CBOR item with definite length and Preferred Serialization
// (RFC 8949, section 4.1). CBOR in byte strings must be checked separately.
func CheckEncoding(data []byte) error {
	rest, err := checkItem(data, 0)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("data after the CBOR item")
	}
	return nil
}

func checkItem(data []byte, depth int) ([]byte, error) {
	if depth > maxDepth {
		return nil, errors.New("CBOR is nested too deeply")
	}
	if len(data) == 0 {
		return nil, errors.New("CBOR is truncated")
	}
	major, info := data[0]>>5, data[0]&0x1f
	rest := data[1:]
	arg := uint64(info)
	switch {
	case info == 31:
		return nil, errors.New("indefinite length is not allowed")
	case info > 27:
		return nil, errors.New("invalid CBOR")
	case info >= 24:
		size := 1 << (info - 24)
		if len(rest) < size {
			return nil, errors.New("CBOR is truncated")
		}
		var buf [8]byte
		copy(buf[8-size:], rest[:size])
		arg, rest = binary.BigEndian.Uint64(buf[:]), rest[size:]
		if major == 7 {
			return rest, checkSimpleOrFloat(info, arg)
		}
		smallest := [...]uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24]
		if arg < smallest {
			return nil, errors.New("not Preferred Serialization")
		}
	}

	children := uint64(0)
	switch major {
	case 2, 3:
		if arg > uint64(len(rest)) {
			return nil, errors.New("CBOR is truncated")
		}
		return rest[arg:], nil
	case 4:
		children = arg
	case 5:
		if arg > uint64(len(rest)) { // prevents the overflow in 2*arg
			return nil, errors.New("CBOR is truncated")
		}
		children = 2 * arg
	case 6:
		children = 1
	}
	for ; children > 0; children-- {
		var err error
		if rest, err = checkItem(rest, depth+1); err != nil {
			return nil, err
		}
	}
	return rest, nil
}

func checkSimpleOrFloat(info byte, arg uint64) error {
	var value any
	switch info {
	case 24:
		if arg < 32 {
			return errors.New("invalid CBOR")
		}
		return nil
	case 25:
		return nil
	case 26:
		value = math.Float32frombits(uint32(arg))
	case 27:
		value = math.Float64frombits(arg)
	}
	enc, err := shortFloat.Marshal(value)
	if err != nil {
		return err
	}
	if len(enc) != 1+1<<(info-24) {
		return fmt.Errorf("floating-point number is not in Preferred Serialization")
	}
	return nil
}
