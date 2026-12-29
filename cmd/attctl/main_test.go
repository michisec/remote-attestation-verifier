package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func write(t *testing.T, path, content string) string {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAPIKey(t *testing.T) {
	cases := []struct {
		name, yaml, key string
		known           bool
	}{
		{"direct", "api: {encryption: {key: 'abc='}}", "abc=", true},
		{"secret", "api:\n  encryption:\n    key: !secret api_key\nwifi: !include x.yaml", "hidden=", true},
		{"unknown secret", "api: {encryption: {key: !secret missing}}", "", false},
		{"no encryption", "api:\n", "", true},
		{"no api", "wifi: {ssid: x}", "", false},
		{"packages", "packages: {a: !include b.yaml}\napi:\n", "", false},
		{"Substitution", "api: {encryption: {key: '${key}'}}", "", false},
		{"included", "api: !include api.yaml", "", false},
		{"included with options", "api: !include {file: api.yaml}", "", false},
		{"encryption included", "api: {encryption: !include x.yaml}", "", false},
		{"key included", "api: {encryption: {key: !include x.yaml}}", "", false},
		{"key from environment", "api: {encryption: {key: !env_var KEY}}", "", false},
		{"alias for api", "x: &a {encryption: {key: 'abc='}}\napi: *a", "", false},
		{"alias for encryption", "x: &a {key: 'abc='}\napi: {encryption: *a}", "", false},
		{"alias for key", "x: &a 'abc='\napi: {encryption: {key: *a}}", "", false},
		{"merge next to api", "<<: !include base.yaml\napi:\n", "", false},
		{"merge next to api with options", "api: {port: 6053}\n<<: !include base.yaml", "", false},
		{"merge in api", "api: {<<: !include base.yaml, port: 6053}", "", false},
		{"merge in encryption", "api: {encryption: {<<: !include base.yaml}}", "", false},
		{"key wins over merge", "<<: !include base.yaml\napi: {encryption: {key: 'abc='}}", "abc=", true},
		{"api from substitution", "api: ${api}", "", false},
		{"name from substitution", "api: {'${x}': {key: 'abc='}}", "", false},
		{"api twice", "api:\napi: {encryption: {key: 'abc='}}", "", false},
		{"encryption without key", "api: {encryption: }", "", false},
		{"empty key", "api: {encryption: {key: ''}}", "", false},
		{"empty secret", "api: {encryption: {key: !secret empty}}", "", false},
		{"secret from elsewhere", "api: {encryption: {key: !secret other}}", "", false},
		{"whole file included", "!include x.yaml", "", false},
		{"no encryption, options", "api: {port: 6053, actions: !include x.yaml}", "", true},
	}
	folder := t.TempDir()
	write(t, filepath.Join(folder, "secrets.yaml"), "api_key: hidden=\nwifi: x\nempty: ''\nother: !env_var KEY\n")
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			key, known, err := keyFromFile(write(t, filepath.Join(folder, "g.yaml"), c.yaml))
			if err != nil || key != c.key || known != c.known {
				t.Fatalf("%q %v %v", key, known, err)
			}
		})
	}
}

// Even after 'esphome config' an empty key never comes without an error.
func TestKeyFromConfig(t *testing.T) {
	for config, want := range map[string]string{
		"api: {encryption: {key: 'abc='}}":                   "abc=",
		"x: &id001 {key: 'abc='}\napi: {encryption: *id001}": "abc=",
		"api: {port: 6053}":                                  "not encrypted",
		"api:":                                               "not encrypted",
		"api: {encryption: {}}":                              "no key",
		"api: {encryption: {key: ''}}":                       "not found",
		"api: {encryption: {key: !secret x}}":                "not found",
		"api: !include x.yaml":                               "not found",
		"wifi: {ssid: x}":                                    "not found",
		"":                                                   "not readable",
		"a: b: c":                                            "not readable",
	} {
		key, err := keyFromConfig([]byte(config))
		if key != "" && err == nil && key == want {
			continue
		}
		if key != "" || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %q %v", config, key, err)
		}
	}
}

func TestProjectBuiltElsewhere(t *testing.T) {
	folder := t.TempDir()
	path := write(t, filepath.Join(folder, "g.yaml"), "")
	for _, built := range []string{"/workspaces/x/.esphome/build/my-device", `C:\\x\\.esphome\\build\\my-device`} {
		write(t, filepath.Join(folder, ".esphome/storage/g.yaml.json"), `{"name":"g1","address":"g1.local","build_path":"`+built+`"}`)
		p, err := openProject(path)
		if err != nil || p.build != filepath.Join(folder, ".esphome/build/my-device") {
			t.Fatal(p, err)
		}
	}
	if _, err := openProject(write(t, filepath.Join(folder, "new.yaml"), "")); err == nil || !strings.Contains(err.Error(), "esphome compile") {
		t.Fatal(err)
	}
}

func TestEnvironmentIsNotSaved(t *testing.T) {
	path := write(t, filepath.Join(t.TempDir(), "c.json"), `{"verifier":"http://a","admin_token":"from-file"}`)
	t.Setenv("ATTCTL_CONFIG", path)
	t.Setenv("ATT_ADMIN_TOKEN", "from-env")
	s, err := loadSettings()
	if err != nil || s.AdminToken != "from-env" {
		t.Fatal(s, err)
	}
	if err := s.rememberHost("g", "1.2.3.4"); err != nil {
		t.Fatal(err)
	}
	content, _ := os.ReadFile(path)
	if !bytes.Contains(content, []byte("from-file")) || bytes.Contains(content, []byte("from-env")) || !bytes.Contains(content, []byte("1.2.3.4")) {
		t.Fatalf("%s", content)
	}
}

func TestSettingsAreReplacedAtOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no file modes and does not replace open files")
	}
	folder := t.TempDir()
	path := write(t, filepath.Join(folder, "c.json"), `{"admin_token":"old"}`)
	os.Chmod(path, 0o644)
	before, err := os.Open(path) // still sees the previous content if the file is replaced and not overwritten
	if err != nil {
		t.Fatal(err)
	}
	defer before.Close()
	link := filepath.Join(folder, "link.json")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, link} {
		if err := (&settings{AdminToken: "new", path: name}).save(); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Lstat(path); err != nil || info.Mode() != 0o600 {
			t.Fatal(info.Mode(), err)
		}
	}
	if content, _ := io.ReadAll(before); string(content) != `{"admin_token":"old"}` {
		t.Fatalf("overwritten in place: %s", content)
	}
	if info, _ := os.Lstat(link); info.Mode()&os.ModeSymlink == 0 {
		t.Fatal("the link is gone")
	}
	if entries, _ := os.ReadDir(folder); len(entries) != 2 {
		t.Fatal("temporary files left behind:", entries)
	}
	if content, _ := os.ReadFile(path); !bytes.Contains(content, []byte(`"new"`)) {
		t.Fatalf("%s", content)
	}
}

func TestSetup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "attctl", "config.json")
	t.Setenv("ATTCTL_CONFIG", path)
	r, stop, err := startLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	var out bytes.Buffer
	if err := run([]string{"setup", "--verifier", r.URL, "--token", "wrong"}, nil, &out); err == nil {
		t.Fatal("stored a wrong token")
	}
	if err := run([]string{"setup", "--verifier", r.URL}, strings.NewReader("ATT_ADMIN_TOKEN="+r.Token+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if s, _ := loadSettings(); s.AdminToken != r.Token || s.Verifier != r.URL {
		t.Fatal(s)
	}
	if info, _ := os.Stat(path); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatal("token is readable by others:", info.Mode())
	}
}

func TestSetupFromPipe(t *testing.T) {
	t.Setenv("ATTCTL_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	v, stop, err := startLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, end := range []string{"\n", "\r\n", ""} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w.WriteString(v.Token + end)
		w.Close()
		if err := run([]string{"setup", "--verifier", v.URL}, r, &bytes.Buffer{}); err != nil {
			t.Fatalf("%q: %v", end, err)
		}
		if s, _ := loadSettings(); s.AdminToken != v.Token {
			t.Fatalf("%q: %q", end, s.AdminToken)
		}
	}
}

func TestSetupWarnsAboutHTTP(t *testing.T) {
	t.Setenv("ATTCTL_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	for scheme, want := range map[string]bool{"http": true, "https": false} {
		var out bytes.Buffer
		run([]string{"setup", "--verifier", scheme + "://127.0.0.1:1", "--token", "x"}, nil, &out) // nobody answers there
		if got := strings.Contains(out.String(), "Warning"); got != want {
			t.Errorf("%s: %q", scheme, out.String())
		}
	}
}

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"Größe ÄÖÜß éñ 漢字 → 5 °C":                       "Größe ÄÖÜß éñ 漢字 → 5 °C",
		"u\u0308":                                       "u\u0308", // ü from two characters
		"\x1b[31mred\x1b[0m":                            "[31mred[0m",
		"good\rbad":                                     "good bad",
		"a\nb\tc\u2028d\u2029e":                         "a b c d e",
		"\x00\a\b\x7f\u0085\u009b":                      "",
		"\u202aa\u202eb\u2066c\u2069\u200e\u200f\u061c": "abc",
		"a\u200b\u200d\u2060\ufeff\u00adb\U000E0041":    "ab",
		"a\ufe0f\u3164b":                                "ab",
		"a\x9bb":                                        "a\uFFFDb",
	} {
		if got := clean(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// All output has to go through printf.
func TestNoOtherOutput(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if name == "output.go" || strings.HasSuffix(name, "_test.go") {
			continue
		}
		content, _ := os.ReadFile(name)
		for _, call := range []string{"fmt.Print", "fmt.Fprint", "json.NewEncoder", "println("} {
			if bytes.Contains(content, []byte(call)) {
				t.Errorf("%s uses %s", name, call)
			}
		}
	}
}

func TestArguments(t *testing.T) {
	t.Setenv("ATTCTL_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	for args, want := range map[string]string{
		"erase x.yaml":                  "unknown command",
		"check":                         "exactly one YAML file",
		"check a.yaml b.yaml":           "exactly one YAML file",
		"check missing.yaml --host 1.2": "does not exist",
		"check --host 1.2 missing.yaml": "does not exist",
		"setup --verifier 1.2.3.4":      "http://",
	} {
		if err := run(strings.Fields(args), nil, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", args, err)
		}
	}
	var out bytes.Buffer
	if err := run(nil, nil, &out); err != nil || !strings.Contains(out.String(), "attctl deploy") {
		t.Fatal(err)
	}
}
