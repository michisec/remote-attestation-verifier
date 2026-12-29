package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const minTokenLength = 16

// readToken returns the admin token that applies: from the environment, from the options of the
// Home Assistant app, otherwise the generated one. The error is fs.ErrNotExist if there is none yet.
func readToken(options, file string) (string, error) {
	// A variable that is set but empty is a mistake, for example a failed command in verifier.env.
	if token, set := os.LookupEnv("ATT_ADMIN_TOKEN"); set {
		if len(token) < minTokenLength {
			return "", fmt.Errorf("ATT_ADMIN_TOKEN must have at least %d characters. Remove it to have a token generated", minTokenLength)
		}
		return token, nil
	}
	// Only the Home Assistant app has this file. Its users could not look up a generated token.
	content, err := os.ReadFile(options)
	if err == nil {
		var o struct {
			AdminToken string `json:"admin_token"`
		}
		if json.Unmarshal(content, &o) != nil || len(o.AdminToken) < minTokenLength {
			return "", fmt.Errorf("enter an admin_token with at least %d characters in the configuration of the app", minTokenLength)
		}
		return o.AdminToken, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if content, err = os.ReadFile(file); err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(content))
	if len(token) < minTokenLength {
		return "", fmt.Errorf("%s is damaged. Set ATT_ADMIN_TOKEN instead", file)
	}
	return token, nil
}

// createToken generates the admin token. The file appears complete or not at all.
func createToken(file string) (string, error) {
	random := make([]byte, 24)
	rand.Read(random) // never fails
	token := hex.EncodeToString(random)
	f, err := os.CreateTemp(filepath.Dir(file), ".admin-token-*") // only readable by the owner
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(token + "\n")
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return "", err
	}
	return token, os.Rename(f.Name(), file)
}

// printToken is the command "verifier token". The image has no shell to read the file with.
func printToken(options, file string) error {
	token, err := readToken(options, file)
	if errors.Is(err, fs.ErrNotExist) {
		return errors.New("there is no admin token yet. Start the verifier first, it generates one")
	}
	if err != nil {
		return err
	}
	fmt.Println(token)
	return nil
}
