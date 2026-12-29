package main

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"

	"golang.org/x/term"

	"github.com/michisec/remote-attestation-verifier/client"
)

func setup(s *settings, o options, in io.Reader, out io.Writer) error {
	if !strings.HasPrefix(o.verifier, "http://") && !strings.HasPrefix(o.verifier, "https://") {
		return errors.New("please give --verifier http://ADDRESS:8080")
	}
	if strings.HasPrefix(o.verifier, "http://") {
		printf(out, "Warning: http:// is not encrypted. Anyone who reads along on the network gets the admin token, and can forge results.\n")
	}
	if o.token == "" {
		printf(out, "Admin token (shown by 'docker compose exec verifier /verifier token'): ")
		line, err := readSecret(in, out)
		if err != nil {
			return err
		}
		o.token = strings.TrimPrefix(strings.TrimSpace(line), "ATT_ADMIN_TOKEN=")
	}
	if err := (client.Verifier{URL: o.verifier, Token: o.token}).CheckToken(); err != nil {
		return err
	}
	s.Verifier, s.AdminToken = o.verifier, o.token
	if err := s.save(); err != nil {
		return err
	}
	printf(out, "Saved to %s\n", s.path)
	return nil
}

func readSecret(in io.Reader, out io.Writer) (string, error) {
	f, ok := in.(*os.File)
	if !ok || !term.IsTerminal(int(f.Fd())) {
		line, err := bufio.NewReader(in).ReadString('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
		return line, err
	}
	fd := int(f.Fd())
	before, err := term.GetState(fd)
	if err != nil {
		return "", err
	}
	// Without this, Ctrl+C would leave behind a terminal that no longer shows any input.
	interrupt := make(chan os.Signal, 1)
	defer close(interrupt)
	signal.Notify(interrupt, os.Interrupt)
	defer signal.Stop(interrupt)
	go func() {
		if _, pressed := <-interrupt; pressed {
			term.Restore(fd, before)
			os.Exit(130)
		}
	}()
	line, err := term.ReadPassword(fd)
	printf(out, "\n")
	return string(line), err
}
