package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/michisec/remote-attestation-verifier/device"
)

type project struct {
	yaml    string
	name    string
	address string // from ESPHome, usually <name>.local
	build   string
}

// openProject reads what ESPHome stores next to the YAML file when building.
func openProject(path string) (*project, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("%s does not exist", path)
	}
	data := os.Getenv("ESPHOME_DATA_DIR")
	if data == "" {
		data = filepath.Join(filepath.Dir(path), ".esphome")
	}
	var stored struct {
		Name      string `json:"name"`
		Address   string `json:"address"`
		BuildPath string `json:"build_path"`
	}
	content, err := os.ReadFile(filepath.Join(data, "storage", filepath.Base(path)+".json"))
	if err == nil {
		err = json.Unmarshal(content, &stored)
	}
	if err != nil || stored.Name == "" {
		return nil, fmt.Errorf("%s has not been built here yet. First run: esphome compile %s", filepath.Base(path), path)
	}
	// build_path is absolute and no longer right if the build ran in the container and attctl runs outside.
	folder := stored.BuildPath[strings.LastIndexAny(stored.BuildPath, `/\`)+1:]
	return &project{path, stored.Name, stored.Address, filepath.Join(data, "build", folder)}, nil
}

func (p *project) firmware() (*device.Firmware, error) {
	app, err := os.ReadFile(filepath.Join(p.build, "build", p.name+".bin"))
	if err != nil {
		return nil, err
	}
	tee, err := os.ReadFile(filepath.Join(p.build, "build", "esp_tee", "esp_tee.bin"))
	if err != nil {
		return nil, err
	}
	return device.Parse(app, tee)
}
