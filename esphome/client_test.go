package esphome

import (
	"bufio"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"
	"google.golang.org/protobuf/encoding/protowire"
)

var testKey = base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))

// fakeDevice plays the other side: accept one login, list actions, answer "echo" with an event.
func fakeDevice(t *testing.T, key string) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		var wire transport = plain{conn, r}
		if key != "" {
			if wire = accept(conn, r, key); wire == nil {
				return
			}
		}
		for {
			kind, body, err := wire.receive()
			if err != nil {
				return
			}
			switch kind {
			case helloRequest:
				wire.send(pingRequest, nil) // pings can arrive at any time
				wire.send(helloResponse, appendString(appendVarint(nil, 1, 1), 4, "test-dévice"))
			case listRequest:
				service := protowire.AppendFixed32(protowire.AppendTag(appendString(nil, 1, "echo"), 2, protowire.Fixed32Type), 0xDEADBEEF)
				wire.send(listService, service)
				wire.send(12, []byte{0x0a, 1, 'x'}) // other entities
				wire.send(listDone, nil)
			case executeService:
				var argument string
				fields(body, func(n protowire.Number, v value) {
					if n == 2 {
						fields(v.bytes, func(n protowire.Number, v value) { argument = string(v.bytes) })
					}
				})
				reply := "text"
				if argument == "broken" {
					reply = "error"
				}
				entry := appendString(appendString(nil, 1, reply), 2, argument)
				wire.send(eventMessage, appendVarint(appendBytes(appendString(nil, 1, "other"), 2, entry), 5, 1))
				wire.send(eventMessage, appendBytes(appendString(nil, 1, "event"), 2, entry)) // action, not an event
				wire.send(eventMessage, appendVarint(appendBytes(appendString(nil, 1, "event"), 2, entry), 5, 1))
			}
		}
	}()
	return listener.Addr().String()
}

func accept(conn net.Conn, r *bufio.Reader, key string) transport {
	psk, _ := base64.StdEncoding.DecodeString(key)
	h, _ := noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256),
		Pattern:     noise.HandshakeNN, Prologue: []byte("NoiseAPIInit\x00\x00"), PresharedKey: psk,
	})
	readFrame(r)
	writeFrame(conn, []byte("\x01test-dévice\x00aabbccddeeff\x00"))
	first, err := readFrame(r)
	if err != nil {
		return nil
	}
	if _, _, _, err := h.ReadMessage(nil, first[1:]); err != nil {
		writeFrame(conn, []byte("\x01Handshake MAC failure"))
		return nil
	}
	answer, in, out, _ := h.WriteMessage(nil, nil)
	writeFrame(conn, append([]byte{0}, answer...))
	return &encrypted{conn, r, out, in}
}

func TestCall(t *testing.T) {
	for name, key := range map[string]string{"plain": "", "encrypted": testKey} {
		t.Run(name, func(t *testing.T) {
			c, err := Dial(t.Context(), fakeDevice(t, key), key)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if c.Name != "test-dévice" {
				t.Fatal(c.Name)
			}
			long := strings.Repeat("ä", 2000)
			for _, text := range []string{"hallo", long, ""} {
				data, err := c.Call("echo", "event", time.Second, text)
				if err != nil || data["text"] != text {
					t.Fatalf("%v %q", err, data["text"])
				}
			}
			if _, err := c.Call("echo", "event", time.Second, "broken"); err == nil || !strings.Contains(err.Error(), "broken") {
				t.Fatal(err)
			}
			if _, err := c.Call("missing", "event", time.Second); err == nil {
				t.Fatal("accepted an unknown action")
			}
		})
	}
}

func TestDialErrors(t *testing.T) {
	other := base64.StdEncoding.EncodeToString(make([]byte, 32))
	if _, err := Dial(t.Context(), fakeDevice(t, testKey), other); !errors.Is(err, ErrKey) {
		t.Fatal("wrong key:", err)
	}
	if _, err := Dial(t.Context(), fakeDevice(t, testKey), "short"); err == nil {
		t.Fatal("accepted an invalid key")
	}
	if _, err := Dial(t.Context(), fakeDevice(t, testKey), ""); err == nil {
		t.Fatal("connected to an encrypted device without a key")
	}
}

func TestSplitAddress(t *testing.T) {
	for address, want := range map[string][2]string{
		"fd00::20":            {"fd00::20", "6053"},
		"[fd00::20]":          {"fd00::20", "6053"},
		"[fd00::20]:6054":     {"fd00::20", "6054"},
		"[fe80::1%eth0]:6054": {"fe80::1%eth0", "6054"},
		"1.2.3.4":             {"1.2.3.4", "6053"},
		"1.2.3.4:6054":        {"1.2.3.4", "6054"},
		"g1.local":            {"g1.local", "6053"},
		"g1.local:6054":       {"g1.local", "6054"},
		"g1.local:":           {"g1.local", "6053"},
	} {
		if host, port := SplitAddress(address); host != want[0] || port != want[1] {
			t.Errorf("%s: %q %q", address, host, port)
		}
	}
}

func TestTimeout(t *testing.T) {
	c, err := Dial(t.Context(), fakeDevice(t, ""), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call("echo", "never-arrives", 100*time.Millisecond, "x"); err == nil {
		t.Fatal("waiting never ends")
	}
}

func FuzzParseEvent(f *testing.F) {
	f.Add(appendVarint(appendBytes(appendString(nil, 1, "e"), 2, appendString(nil, 1, "k")), 5, 1))
	f.Fuzz(func(t *testing.T, data []byte) { parseEvent(data) })
}
