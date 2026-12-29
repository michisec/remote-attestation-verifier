package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSetupHidesTokenInTerminal(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Skip("no pseudo terminals here:", err)
	}
	defer master.Close()
	control, err := master.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var number int
	control.Control(func(fd uintptr) {
		if err = unix.IoctlSetPointerInt(int(fd), unix.TIOCSPTLCK, 0); err == nil {
			number, err = unix.IoctlGetInt(int(fd), unix.TIOCGPTN)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	terminal, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer terminal.Close()
	echo := func() bool {
		state, err := unix.IoctlGetTermios(int(terminal.Fd()), unix.TCGETS)
		if err != nil {
			t.Fatal(err)
		}
		return state.Lflag&unix.ECHO != 0
	}

	t.Setenv("ATTCTL_CONFIG", filepath.Join(t.TempDir(), "c.json"))
	v, stop, err := startLocal()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	done := make(chan error, 1)
	go func() { done <- run([]string{"setup", "--verifier", v.URL}, terminal, &bytes.Buffer{}) }()
	for deadline := time.Now().Add(2 * time.Second); echo() && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	fmt.Fprintf(master, "%s\n", v.Token)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	master.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	screen := make([]byte, 1000)
	if n, _ := master.Read(screen); bytes.Contains(screen[:n], []byte(v.Token)) {
		t.Fatalf("the token is visible: %q", screen[:n])
	}
	if !echo() {
		t.Fatal("the terminal stays invisible")
	}
	if s, _ := loadSettings(); s.AdminToken != v.Token {
		t.Fatal("wrong token stored")
	}
}
