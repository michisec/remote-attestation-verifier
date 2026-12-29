package api

import (
	"net/http"
	"time"

	"github.com/michisec/remote-attestation-verifier/internal/policy"
	"github.com/michisec/remote-attestation-verifier/internal/release"
)

// Response of GET /devices, meant for the dashboard. Contains no secrets and no device serial numbers.
type deviceView struct {
	DeviceID   string         `json:"device_id"`
	SecureBoot bool           `json:"secure_boot"`
	Profile    string         `json:"profile"`
	KID        hexBytes       `json:"kid"`
	Firmware   []firmwareView `json:"firmware"`
	Results    []resultView   `json:"results"` // newest first
}

type firmwareView struct {
	Version        string   `json:"version"`
	AppHash        hexBytes `json:"app_hash"`
	TEEHash        hexBytes `json:"tee_hash"`
	RequiredChecks []string `json:"required_checks"`
	Source         string   `json:"source,omitempty"`
}

type resultView struct {
	At      time.Time       `json:"at"`
	Result  string          `json:"result"` // trusted, warning, untrusted or rejected
	Version string          `json:"version"`
	AppHash hexBytes        `json:"app_hash"`
	TEEHash hexBytes        `json:"tee_hash"`
	Reasons []policy.Reason `json:"reasons"`
}

const shownResults = 60

func (s *Server) listDevices(w http.ResponseWriter, _ *http.Request) {
	ids, err := s.Store.DeviceIDs()
	views := []deviceView{}
	for _, id := range ids {
		var view deviceView
		if view, err = s.describe(id); err != nil {
			break
		}
		views = append(views, view)
	}
	if err != nil {
		failStore(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reply(w, http.StatusOK, map[string]any{"now": s.Now().UTC(), "version": release.Version, "devices": views})
}

func (s *Server) describe(id string) (deviceView, error) {
	device, err := s.Store.Device(id)
	if err != nil {
		return deviceView{}, err
	}
	view := deviceView{DeviceID: id, SecureBoot: device.SecureBoot, Profile: device.Key.Profile.URI, KID: device.Key.KID,
		Firmware: []firmwareView{}, Results: []resultView{}}
	firmware, err := s.Store.References(id)
	if err != nil {
		return view, err
	}
	for _, f := range firmware {
		view.Firmware = append(view.Firmware, firmwareView{f.Version, f.AppHash, f.TEEHash, f.RequiredChecks, f.Source})
	}
	results, err := s.Store.Results(id, shownResults)
	for _, r := range results {
		view.Results = append(view.Results, resultView{r.At.UTC(), r.Result, r.Version, r.AppHash, r.TEEHash, r.Reasons})
	}
	return view, err
}
