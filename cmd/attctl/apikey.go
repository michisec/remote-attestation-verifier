package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// errUnencrypted means that the configuration really contains no key. Only --insecure allows connecting then.
var errUnencrypted = errors.New("use --insecure to connect without encryption. Anyone on the network can then pose as the device")

// apiKey looks up the key of the native API. It never returns an empty key without an error.
func (p *project) apiKey() (string, error) {
	if key := os.Getenv("ESPHOME_API_KEY"); key != "" {
		return key, nil
	}
	key, known, err := keyFromFile(p.yaml)
	switch {
	case err != nil || known && key != "":
		return key, err
	case known:
		return "", notEncrypted()
	}
	// With packages, includes or substitutions only ESPHome itself knows the final configuration.
	var out bytes.Buffer
	c := esphomeCommand("config", "--show-secrets", p.yaml)
	c.Stdout = &out
	if err := runESPHome(c); errors.Is(err, exec.ErrNotFound) {
		return "", errors.New("API key not found. Please provide it in ESPHOME_API_KEY")
	} else if err != nil {
		return "", errors.New("esphome cannot read the YAML file, please run 'esphome config'")
	}
	return keyFromConfig(out.Bytes())
}

func notEncrypted() error {
	return fmt.Errorf("the API of the device is not encrypted. Please add 'encryption:' with a key below 'api:', or %w", errUnencrypted)
}

// keyFromConfig reads the output of 'esphome config', in which everything is resolved.
func keyFromConfig(content []byte) (string, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil || len(doc.Content) == 0 {
		return "", errors.New("the output of 'esphome config' is not readable. Please provide the API key in ESPHOME_API_KEY")
	}
	root := doc.Content[0]
	api := follow(child(root, "api"))
	encryption := follow(child(api, "encryption"))
	key := follow(child(encryption, "key"))
	switch {
	case isText(key):
		return key.Value, nil
	case withoutEncryption(root, api):
		return "", notEncrypted()
	case encryption != nil && key == nil && (isNull(encryption) || isPlain(encryption)):
		// Home Assistant hands such a device its key later, so it is not in the project.
		return "", fmt.Errorf("the YAML file contains 'encryption:' but no key. Please provide the key in ESPHOME_API_KEY, or %w", errUnencrypted)
	}
	return "", errors.New("API key not found in the output of 'esphome config'. Please provide it in ESPHOME_API_KEY")
}

func keyFromFile(path string) (string, bool, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", false, err
	}
	return keyFromYAML(content, filepath.Dir(path))
}

// keyFromYAML reads the key from the YAML file as it is written. known=false means that only ESPHome can tell.
// An empty key with known=true means that there certainly is none.
func keyFromYAML(content []byte, folder string) (key string, known bool, err error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return "", false, err
	}
	if len(doc.Content) == 0 {
		return "", false, nil
	}
	root := doc.Content[0]
	api := child(root, "api")
	node := child(child(api, "encryption"), "key")
	if node != nil && node.Tag == "!secret" {
		var secrets yaml.Node
		content, err := os.ReadFile(filepath.Join(folder, "secrets.yaml"))
		if err != nil || yaml.Unmarshal(content, &secrets) != nil || len(secrets.Content) == 0 {
			return "", false, nil
		}
		node = child(secrets.Content[0], node.Value)
	}
	// A key written here wins over packages and '<<:'.
	if isText(node) && !strings.Contains(node.Value, "$") {
		return node.Value, true, nil
	}
	return "", withoutEncryption(root, api), nil
}

// withoutEncryption is only true if nothing can add 'encryption:' from somewhere else.
func withoutEncryption(root, api *yaml.Node) bool {
	return isPlain(root) && child(root, "packages") == nil && api != nil &&
		(isNull(api) || isPlain(api) && child(api, "encryption") == nil)
}

// child returns the value for a key that is written exactly once in a mapping, otherwise nil.
// It does not look into '!include' and aliases.
func child(node *yaml.Node, name string) (value *yaml.Node) {
	if node == nil || node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value != name {
			continue
		}
		if value != nil {
			return nil
		}
		value = node.Content[i+1]
	}
	return value
}

// isPlain reports whether a mapping consists of exactly the keys that are written in it:
// no '!include', no '<<:', no substitution and no duplicates.
func isPlain(node *yaml.Node) bool {
	if node == nil || node.Kind != yaml.MappingNode || node.Tag != "!!map" {
		return false
	}
	seen := map[string]bool{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i]
		if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || strings.Contains(key.Value, "$") || seen[key.Value] {
			return false
		}
		seen[key.Value] = true
	}
	return true
}

func isNull(node *yaml.Node) bool {
	return node.Kind == yaml.ScalarNode && node.Tag == "!!null"
}

func isText(node *yaml.Node) bool {
	return node != nil && node.Kind == yaml.ScalarNode && node.Tag == "!!str" && node.Value != ""
}

func follow(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.AliasNode {
		return node.Alias
	}
	return node
}
