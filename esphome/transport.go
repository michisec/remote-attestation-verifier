// Package esphome speaks the native API of an ESPHome device, as far as attestation needs it.
package esphome

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/flynn/noise"
	"google.golang.org/protobuf/encoding/protowire"
)

var ErrKey = errors.New("the API key does not match the device")

const maxMessage = 1 << 16

// transport sends single messages consisting of type and Protobuf content.
type transport interface {
	send(kind uint32, body []byte) error
	receive() (kind uint32, body []byte, err error)
}

// plain is the protocol without encryption: 0x00, length and type as varint, content.
type plain struct {
	w io.Writer
	r *bufio.Reader
}

func (p plain) send(kind uint32, body []byte) error {
	frame := protowire.AppendVarint([]byte{0}, uint64(len(body)))
	frame = protowire.AppendVarint(frame, uint64(kind))
	_, err := p.w.Write(append(frame, body...))
	return err
}

func (p plain) receive() (uint32, []byte, error) {
	switch marker, err := p.r.ReadByte(); {
	case err != nil:
		return 0, nil, err
	case marker == 1:
		return 0, nil, errors.New("the device requires encryption, the API key is missing")
	case marker != 0:
		return 0, nil, errors.New("no ESPHome API at this address")
	}
	size, err := binary.ReadUvarint(p.r)
	if err != nil {
		return 0, nil, err
	}
	kind, err := binary.ReadUvarint(p.r)
	if err != nil {
		return 0, nil, err
	}
	if size > maxMessage || kind > maxMessage {
		return 0, nil, errors.New("message is too large")
	}
	body := make([]byte, size)
	_, err = io.ReadFull(p.r, body)
	return uint32(kind), body, err
}

// encrypted is the protocol with Noise_NNpsk0_25519_ChaChaPoly_SHA256.
// Each frame: 0x01, length (2 bytes, big endian), content.
type encrypted struct {
	w       io.Writer
	r       *bufio.Reader
	out, in *noise.CipherState
}

func writeFrame(w io.Writer, body []byte) error {
	frame := binary.BigEndian.AppendUint16([]byte{1}, uint16(len(body)))
	_, err := w.Write(append(frame, body...))
	return err
}

func readFrame(r *bufio.Reader) ([]byte, error) {
	head := make([]byte, 3)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if head[0] != 1 {
		return nil, errors.New("the device answers without encryption")
	}
	body := make([]byte, binary.BigEndian.Uint16(head[1:]))
	_, err := io.ReadFull(r, body)
	return body, err
}

func newEncrypted(conn net.Conn, r *bufio.Reader, key string) (*encrypted, error) {
	psk, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(psk) != 32 {
		return nil, errors.New("the API key must be 32 bytes in Base64")
	}
	handshake, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:           noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256),
		Pattern:               noise.HandshakeNN,
		Initiator:             true,
		Prologue:              []byte("NoiseAPIInit\x00\x00"),
		PresharedKey:          psk,
		PresharedKeyPlacement: 0,
	})
	if err != nil {
		return nil, err
	}
	first, _, _, err := handshake.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(conn, nil); err != nil { // client hello, always empty so far
		return nil, err
	}
	if err := writeFrame(conn, append([]byte{0}, first...)); err != nil {
		return nil, err
	}
	hello, err := readFrame(r) // selected protocol, name, MAC
	if err != nil {
		return nil, err
	}
	if len(hello) == 0 || hello[0] != 1 {
		return nil, errors.New("unknown encryption")
	}
	answer, err := readFrame(r)
	if err != nil {
		return nil, err
	}
	if len(answer) == 0 {
		return nil, errors.New("empty response while connecting")
	}
	if answer[0] != 0 {
		if string(answer[1:]) == "Handshake MAC failure" {
			return nil, ErrKey
		}
		return nil, fmt.Errorf("connection rejected: %q", answer[1:])
	}
	_, out, in, err := handshake.ReadMessage(nil, answer[1:])
	if err != nil {
		return nil, ErrKey
	}
	return &encrypted{conn, r, out, in}, nil
}

func (e *encrypted) send(kind uint32, body []byte) error {
	message := binary.BigEndian.AppendUint16(nil, uint16(kind))
	message = binary.BigEndian.AppendUint16(message, uint16(len(body)))
	frame, err := e.out.Encrypt(nil, nil, append(message, body...))
	if err != nil {
		return err
	}
	return writeFrame(e.w, frame)
}

func (e *encrypted) receive() (uint32, []byte, error) {
	frame, err := readFrame(e.r)
	if err != nil {
		return 0, nil, err
	}
	message, err := e.in.Decrypt(nil, nil, frame)
	if err != nil {
		return 0, nil, err
	}
	if len(message) < 4 || int(binary.BigEndian.Uint16(message[2:])) > len(message)-4 {
		return 0, nil, errors.New("message is corrupted")
	}
	size := int(binary.BigEndian.Uint16(message[2:]))
	return uint32(binary.BigEndian.Uint16(message)), message[4 : 4+size], nil
}
