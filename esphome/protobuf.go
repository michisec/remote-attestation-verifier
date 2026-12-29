package esphome

import "google.golang.org/protobuf/encoding/protowire"

// value is the content of one Protobuf field. Only the wire types that ESPHome uses here are decoded.
type value struct {
	number uint64
	bytes  []byte
}

// fields calls each for every field of a message.
func fields(body []byte, each func(protowire.Number, value)) error {
	for len(body) > 0 {
		number, kind, n := protowire.ConsumeTag(body)
		if n < 0 {
			return protowire.ParseError(n)
		}
		body = body[n:]
		var v value
		switch kind {
		case protowire.VarintType:
			v.number, n = protowire.ConsumeVarint(body)
		case protowire.Fixed32Type:
			var x uint32
			x, n = protowire.ConsumeFixed32(body)
			v.number = uint64(x)
		case protowire.BytesType:
			v.bytes, n = protowire.ConsumeBytes(body)
		default:
			n = protowire.ConsumeFieldValue(number, kind, body)
		}
		if n < 0 {
			return protowire.ParseError(n)
		}
		body = body[n:]
		each(number, v)
	}
	return nil
}

func appendVarint(b []byte, n protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, n, protowire.VarintType), v)
}

func appendBytes(b []byte, n protowire.Number, v []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(b, n, protowire.BytesType), v)
}

func appendString(b []byte, n protowire.Number, v string) []byte { return appendBytes(b, n, []byte(v)) }
