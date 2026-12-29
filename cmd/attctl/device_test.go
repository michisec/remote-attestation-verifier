package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/flynn/noise"
	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/michisec/remote-attestation-verifier/client"
	"github.com/michisec/remote-attestation-verifier/internal/eat"
	"github.com/michisec/remote-attestation-verifier/internal/policy"
)

// With ATTCTL_TEST_MAIN the test program is attctl itself, for tests of exit code and error output.
func TestMain(m *testing.M) {
	if os.Getenv("ATTCTL_TEST_MAIN") != "" {
		main()
		return
	}
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

const (
	profileURI = "https://github.com/michisec/remote-attestation-verifier/eat-profile/es256-v1"
	deviceName = "g1"
)

var apiKey = base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901"))

// image is an ESP image with one segment. The content differs for every text in version.
func image(name, version string) []byte {
	data := make([]byte, 24+8+512)
	data[0], data[1] = 0xE9, 1
	binary.LittleEndian.PutUint32(data[28:], 512)
	binary.LittleEndian.PutUint32(data[0x20:], 0xABCD5432) // esp_app_desc_t
	copy(data[0x30:0x50], version)
	copy(data[0x50:0x70], name)
	return append(data, make([]byte, 16)...)
}

// fakeDevice speaks the native API and signs real tokens. Like the real one it installs an update only when it
// restarts, and may discard it and start the previous firmware again.
type fakeDevice struct {
	address string
	key     string // API key, empty: not encrypted
	slot    string // here 'esphome upload' puts the app
	tee     []byte

	mu       sync.Mutex
	private  *ecdsa.PrivateKey
	app      []byte
	boot     []byte
	counter  uint32
	chain    []byte
	attested int // number of tokens so far

	discard   bool
	lateBoot  int // answer this many requests with the previous firmware before restarting
	eventText string
}

func startDevice(t *testing.T, key string, app, tee []byte) *fakeDevice {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := &fakeDevice{address: listener.Addr().String(), key: key, slot: filepath.Join(t.TempDir(), "slot"),
		private: private, app: app, tee: tee}
	d.restart()
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go d.serve(conn)
		}
	}()
	return d
}

func (d *fakeDevice) set(change func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	change()
}

func (d *fakeDevice) tokens() (n int) {
	d.set(func() { n = d.attested })
	return n
}

func (d *fakeDevice) restart() {
	d.boot, d.counter, d.chain = random(16), 0, make([]byte, 32)
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

// update installs an uploaded app, as the bootloader and on_ota_global_state in attestation.cpp do.
func (d *fakeDevice) update() {
	app, err := os.ReadFile(d.slot)
	if err != nil {
		return
	}
	if d.lateBoot > 0 {
		d.lateBoot--
		return
	}
	os.Remove(d.slot)
	if !d.discard {
		d.app = app
	}
	d.restart()
}

func (d *fakeDevice) serve(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	wire := frames(plainFrames{conn, r})
	if d.key != "" {
		var err error
		if wire, err = acceptNoise(conn, r, d.key); err != nil {
			return
		}
	}
	str := func(b []byte, n protowire.Number, s string) []byte {
		return protowire.AppendString(protowire.AppendTag(b, n, protowire.BytesType), s)
	}
	event := func(name string, data ...string) {
		body := str(nil, 1, name)
		for i := 0; i < len(data); i += 2 {
			body = str(body, 2, string(str(str(nil, 1, data[i]), 2, data[i+1])))
		}
		wire.send(35, protowire.AppendVarint(protowire.AppendTag(body, 5, protowire.VarintType), 1))
	}
	for {
		kind, body, err := wire.receive()
		if err != nil {
			return
		}
		switch kind {
		case 1: // HelloRequest
			wire.send(2, str(nil, 4, deviceName))
		case 11: // ListEntitiesRequest
			for i, action := range []string{"attestation_identity", "attest"} {
				service := protowire.AppendTag(str(nil, 1, action), 2, protowire.Fixed32Type)
				wire.send(41, protowire.AppendFixed32(service, uint32(i)))
			}
			wire.send(19, nil)
		case 42: // ExecuteServiceRequest: action, then the nonce as text
			_, _, n := protowire.ConsumeTag(body)
			action, m := protowire.ConsumeFixed32(body[n:])
			var failure string
			d.set(func() { failure = d.eventText })
			if failure != "" {
				event([]string{"esphome.attestation_identity", "esphome.attestation_token"}[action], "error", failure)
				continue
			}
			if action == 0 {
				event("esphome.attestation_identity", "identity", base64.StdEncoding.EncodeToString(d.identity()))
				continue
			}
			_, _, k := protowire.ConsumeTag(body[n+m:])
			argument, _ := protowire.ConsumeBytes(body[n+m+k:])
			_, _, n = protowire.ConsumeTag(argument)
			nonce, _ := protowire.ConsumeString(argument[n:])
			raw, _ := hex.DecodeString(nonce)
			event("esphome.attestation_token", "nonce", nonce, "token", base64.StdEncoding.EncodeToString(d.token(raw)))
		}
	}
}

func encode(v any) []byte {
	mode, _ := cbor.CoreDetEncOptions().EncMode()
	b, err := mode.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func (d *fakeDevice) coseKey() map[int]any {
	point, _ := d.private.PublicKey.Bytes()
	return map[int]any{1: 2, -1: 1, -2: point[1:33], -3: point[33:]}
}

func (d *fakeDevice) kid() []byte { return hash(encode(d.coseKey())) }

func (d *fakeDevice) ueid() []byte { return append([]byte{1}, make([]byte, 32)...) }

func (d *fakeDevice) identity() []byte {
	return encode([]any{profileURI, d.coseKey(), d.ueid(), make([]byte, 16)})
}

// token measures and signs as described in docs/eat-profile/token.md.
func (d *fakeDevice) token(nonce []byte) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.update()
	d.attested++
	checks := [len(eat.CheckNames)]eat.Result{eat.Success, eat.Success, eat.Success, eat.Success}
	d.counter++
	d.chain = policy.NextChain(d.chain, d.counter, checks)
	results := []any{}
	for i, name := range eat.CheckNames {
		results = append(results, []any{name, checks[i]})
	}
	measurement := func(name string, image []byte) []any {
		return []any{295, encode(map[int]any{1: []any{name}, 2: []any{1, hash(image)}})}
	}
	claims := encode(map[int]any{
		265: profileURI, 10: nonce, 256: d.ueid(), 258: make([]byte, 16), 262: false, 263: 0, 268: d.boot,
		-70001: false, -70002: 0, -70003: d.counter, -70004: map[string]int{}, -70005: d.chain,
		273: []any{measurement("app", d.app), measurement("tee", d.tee)}, 274: []any{[]any{"esphome-tee", results}},
	})
	signer, _ := cose.NewSigner(cose.AlgorithmES256, d.private)
	message := cose.UntaggedSign1Message{Payload: claims, Headers: cose.Headers{Protected: cose.ProtectedHeader{
		cose.HeaderLabelAlgorithm: cose.AlgorithmES256, cose.HeaderLabelKeyID: d.kid()}}}
	if err := message.Sign(rand.Reader, nil, signer); err != nil {
		panic(err)
	}
	raw, err := message.MarshalCBOR()
	if err != nil {
		panic(err)
	}
	return raw
}

type frames interface {
	send(kind uint32, body []byte) error
	receive() (uint32, []byte, error)
}

type plainFrames struct {
	w io.Writer
	r *bufio.Reader
}

func (p plainFrames) send(kind uint32, body []byte) error {
	head := protowire.AppendVarint(protowire.AppendVarint([]byte{0}, uint64(len(body))), uint64(kind))
	_, err := p.w.Write(append(head, body...))
	return err
}

func (p plainFrames) receive() (uint32, []byte, error) {
	if marker, err := p.r.ReadByte(); err != nil {
		return 0, nil, err
	} else if marker != 0 {
		io.WriteString(p.w, "\x00Bad indicator byte")
		io.Copy(io.Discard, p.r) // otherwise closing discards the answer
		return 0, nil, errors.New("client encrypts")
	}
	size, _ := binary.ReadUvarint(p.r)
	kind, err := binary.ReadUvarint(p.r)
	if err != nil || size > 1<<16 {
		return 0, nil, errors.Join(err, errors.New("bad frame"))
	}
	body := make([]byte, size)
	_, err = io.ReadFull(p.r, body)
	return uint32(kind), body, err
}

type noiseFrames struct {
	w       io.Writer
	r       *bufio.Reader
	out, in *noise.CipherState
}

func writeNoise(w io.Writer, body []byte) error {
	_, err := w.Write(append(binary.BigEndian.AppendUint16([]byte{1}, uint16(len(body))), body...))
	return err
}

func readNoise(r *bufio.Reader) ([]byte, error) {
	head, err := r.Peek(3)
	if err != nil {
		return nil, err
	}
	if head[0] != 1 {
		return nil, errors.New("client does not encrypt")
	}
	body := make([]byte, 3+int(binary.BigEndian.Uint16(head[1:])))
	_, err = io.ReadFull(r, body)
	return body[3:], err
}

func acceptNoise(conn net.Conn, r *bufio.Reader, key string) (frames, error) {
	psk, _ := base64.StdEncoding.DecodeString(key)
	h, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256),
		Pattern:     noise.HandshakeNN, Prologue: []byte("NoiseAPIInit\x00\x00"), PresharedKey: psk,
	})
	if err != nil {
		return nil, err
	}
	if _, err := readNoise(r); err != nil {
		conn.Write([]byte{1, 0, 0}) // this is how a device says that it requires encryption
		return nil, err
	}
	writeNoise(conn, []byte("\x01"+deviceName+"\x00aabbccddeeff\x00"))
	first, err := readNoise(r)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := h.ReadMessage(nil, first[1:]); err != nil {
		writeNoise(conn, []byte("\x01Handshake MAC failure"))
		return nil, err
	}
	answer, in, out, err := h.WriteMessage(nil, nil)
	writeNoise(conn, append([]byte{0}, answer...))
	return &noiseFrames{conn, r, out, in}, err
}

func (e *noiseFrames) send(kind uint32, body []byte) error {
	head := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, uint16(kind)), uint16(len(body)))
	frame, err := e.out.Encrypt(nil, nil, append(head, body...))
	if err != nil {
		return err
	}
	return writeNoise(e.w, frame)
}

func (e *noiseFrames) receive() (uint32, []byte, error) {
	frame, err := readNoise(e.r)
	if err != nil {
		return 0, nil, err
	}
	message, err := e.in.Decrypt(nil, nil, frame)
	if err != nil || len(message) < 4 {
		return 0, nil, errors.Join(err, errors.New("bad frame"))
	}
	return uint32(binary.BigEndian.Uint16(message)), message[4:], nil
}

// bench is a project folder, a device that runs its firmware, a real verifier and a replacement for 'esphome'.
type bench struct {
	t        *testing.T
	folder   string
	yaml     string
	build    string
	device   *fakeDevice
	verifier client.Verifier

	commands     []*exec.Cmd // calls of 'esphome' so far
	esphomeError error       // 'esphome' fails with it
}

const encryptedYAML = "api:\n  encryption:\n    key: !secret api_key\n"

func newBench(t *testing.T, key string) *bench {
	t.Helper()
	b := &bench{t: t, folder: t.TempDir()}
	b.yaml, b.build = filepath.Join(b.folder, "g.yaml"), filepath.Join(b.folder, ".esphome/build/g1/build")
	app, tee := image(deviceName, "old"), image("esp_tee", "1")
	write(t, b.yaml, encryptedYAML)
	write(t, filepath.Join(b.folder, "secrets.yaml"), "api_key: "+apiKey+"\n")
	write(t, filepath.Join(b.folder, ".esphome/storage/g.yaml.json"), `{"name":"g1","address":"g1.invalid","build_path":"/x/g1"}`)
	write(t, filepath.Join(b.build, "g1.bin"), string(app))
	write(t, filepath.Join(b.build, "esp_tee/esp_tee.bin"), string(tee))
	write(t, filepath.Join(b.folder, "new.bin"), string(image(deviceName, "new")))
	b.device = startDevice(t, key, app, tee)

	verifier, stop, err := startLocal()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	b.verifier = verifier
	t.Setenv("ATTCTL_CONFIG", filepath.Join(b.folder, "config.json"))
	t.Setenv("ATT_ADMIN_TOKEN", "")
	t.Setenv("ATT_VERIFIER", "")
	t.Setenv("ESPHOME_API_KEY", "")
	t.Setenv("ESPHOME_DATA_DIR", "")
	b.save(verifier)

	run := runESPHome
	runESPHome = b.esphome
	t.Cleanup(func() { runESPHome = run })

	delay, poll, timeout := restartDelay, restartPoll, restartTimeout
	restartDelay, restartPoll, restartTimeout = 0, 10*time.Millisecond, 200*time.Millisecond
	t.Cleanup(func() { restartDelay, restartPoll, restartTimeout = delay, poll, timeout })
	return b
}

// esphome replaces the program: compile builds the new firmware, upload hands it to the device.
func (b *bench) esphome(c *exec.Cmd) error {
	b.commands = append(b.commands, c)
	built := filepath.Join(b.build, "g1.bin")
	from, to := "", ""
	switch c.Args[1] {
	case "compile":
		from, to = filepath.Join(b.folder, "new.bin"), built
	case "upload":
		from, to = built, b.device.slot
	case "config":
		from = filepath.Join(b.folder, "config.yaml")
	}
	content, err := os.ReadFile(from)
	if err = errors.Join(b.esphomeError, err); err != nil {
		return err
	}
	if to == "" {
		_, err = c.Stdout.Write(content)
		return err
	}
	return os.WriteFile(to, content, 0o600)
}

func (b *bench) calls() (out []string) {
	for _, c := range b.commands {
		out = append(out, strings.Join(c.Args[1:], " "))
	}
	return out
}

func (b *bench) save(v client.Verifier) {
	content, _ := json.Marshal(map[string]any{"verifier": v.URL, "admin_token": v.Token, "hosts": map[string]string{deviceName: b.device.address}})
	write(b.t, filepath.Join(b.folder, "config.json"), string(content))
}

func (b *bench) run(command string, options ...string) (string, error) {
	var out bytes.Buffer
	err := run(append([]string{command, b.yaml}, options...), strings.NewReader(""), &out)
	return out.String(), err
}

func (b *bench) program(command string, options ...string) (output string, code int) {
	b.t.Helper()
	c := exec.Command(os.Args[0], append([]string{command, b.yaml}, options...)...)
	c.Env = append(os.Environ(), "ATTCTL_TEST_MAIN=1")
	content, err := c.CombinedOutput()
	if c.ProcessState == nil {
		b.t.Fatal(err)
	}
	return string(content), c.ProcessState.ExitCode()
}

func (b *bench) mustRun(command string, options ...string) string {
	b.t.Helper()
	out, err := b.run(command, options...)
	if err != nil {
		b.t.Fatalf("%s: %v\n%s", command, err, out)
	}
	return out
}

type overview struct {
	Devices []struct {
		KID      string `json:"kid"`
		Firmware []struct {
			Version string `json:"version"`
		} `json:"firmware"`
	} `json:"devices"`
}

func (b *bench) overview() (answer overview) {
	if err := (client.Verifier{URL: b.verifier.URL}).Do("GET", "/devices", nil, &answer); err != nil {
		b.t.Fatal(err)
	}
	return answer
}

func (b *bench) registered() int { return len(b.overview().Devices) }

// versions lists the firmware the verifier allows, oldest first.
func (b *bench) versions() (out []string) {
	for _, d := range b.overview().Devices {
		for _, f := range d.Firmware {
			out = append(out, f.Version)
		}
	}
	return out
}

func hash(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}
