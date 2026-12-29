// attctl enrolls ESPHome devices with the verifier and checks them.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
)

const usage = `attctl enrolls ESPHome devices with the verifier and checks them.

  attctl setup --verifier http://ADDRESS:8080   save verifier and admin token once
  attctl enroll device.yaml --host ADDRESS      register the device and its firmware
  attctl deploy device.yaml                     build, register, upload over Wi-Fi, check
  attctl check  device.yaml                     check now
  attctl firmware device.yaml                   only register the built firmware
  attctl test   device.yaml                     check without your own verifier, for trying it out

attctl remembers --host. Without an API key in the YAML file it only connects with --insecure.
"attctl <command> -h" shows all options.
`

type options struct {
	host       string
	replace    bool
	secureBoot bool
	dryRun     bool
	insecure   bool
	verifier   string
	token      string
}

func main() {
	slog.SetDefault(slog.New(slog.DiscardHandler)) // messages of the built-in verifier
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		if !errors.Is(err, flag.ErrHelp) && !errors.Is(err, errUntrusted) {
			printf(os.Stderr, "Error: %s\n", err)
		}
		os.Exit(1)
	}
}

var errUntrusted = errors.New("not trusted")

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		printf(out, usage)
		return nil
	}
	command := args[0]
	o, files, err := parseArgs(command, args[1:])
	if err != nil {
		return err
	}
	s, err := loadSettings()
	if err != nil {
		return err
	}
	if command == "setup" {
		return setup(s, o, in, out)
	}
	if len(files) != 1 {
		return fmt.Errorf("please give exactly one YAML file: attctl %s device.yaml", command)
	}
	if command == "deploy" {
		if err := esphomeRun("compile", files[0]); err != nil {
			return err
		}
	}
	p, err := openProject(files[0])
	if err != nil {
		return err
	}
	return (&session{settings: s, project: p, options: o, out: out}).run(command)
}

// parseArgs accepts options before and after the YAML file.
func parseArgs(command string, args []string) (o options, files []string, err error) {
	flags := flag.NewFlagSet("attctl "+command, flag.ContinueOnError)
	switch command {
	case "setup":
		flags.StringVar(&o.verifier, "verifier", "", "address of the verifier")
		flags.StringVar(&o.token, "token", "", "admin token. Better leave it out and enter it when asked: on the command line it ends up in the shell history")
	case "firmware":
		flags.BoolVar(&o.replace, "replace", false, "no longer allow older firmware of the device")
		flags.BoolVar(&o.dryRun, "dry-run", false, "only show, do not register anything")
	case "enroll", "deploy", "check", "test":
		flags.StringVar(&o.host, "host", "", "IP address or name of the device, optionally with :port")
		flags.BoolVar(&o.insecure, "insecure", false, "connect even if the YAML file contains no API key. Anyone on the network can then pose as the device")
		if command == "enroll" {
			flags.BoolVar(&o.secureBoot, "secure-boot", false, "only if you have verified it yourself with 'espefuse summary'")
			flags.BoolVar(&o.replace, "replace", false, "replace the existing key, e.g. after erasing the flash")
		}
		if command == "deploy" {
			flags.BoolVar(&o.replace, "replace", false, "no longer allow older firmware once the device proves that it runs the new one")
		}
	default:
		return o, nil, fmt.Errorf("unknown command %q, see attctl help", command)
	}
	for rest := args; ; {
		if err := flags.Parse(rest); err != nil {
			return o, nil, err
		}
		if rest = flags.Args(); len(rest) == 0 {
			return o, files, nil
		}
		files, rest = append(files, rest[0]), rest[1:]
	}
}
