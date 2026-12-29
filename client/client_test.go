package client

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func serve(t *testing.T, handle http.HandlerFunc) string {
	server := httptest.NewServer(handle)
	t.Cleanup(server.Close)
	return server.URL
}

func TestTokenIsOnlySentWhereNeeded(t *testing.T) {
	var got string
	v := Verifier{Token: "secret", URL: serve(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
		w.Write([]byte("{}"))
	})}
	for call, want := range map[string]string{
		"POST /devices": "Bearer secret", "POST /reference-values": "Bearer secret",
		"GET /devices": "", "POST /challenge": "", "POST /verify": "",
	} {
		method, path, _ := strings.Cut(call, " ")
		if err := v.Do(method, path, nil, nil); err != nil || got != want {
			t.Errorf("%s: %q %v", call, got, err)
		}
	}
}

// Go passes on the header if only port or scheme change, so the other address would receive the token.
func TestRedirectIsAnError(t *testing.T) {
	reached := false
	target := serve(t, func(w http.ResponseWriter, r *http.Request) {
		reached = true
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte(`{"error":"device_id, ueid, oemid and secure_boot are required"}`))
	})
	for _, status := range []int{301, 302, 303, 307, 308} {
		v := Verifier{Token: "secret", URL: serve(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target+r.URL.Path, status)
		})}
		for name, err := range map[string]error{"token": v.CheckToken(), "challenge": v.Do("POST", "/challenge", map[string]string{}, nil)} {
			if err == nil || !strings.Contains(err.Error(), "redirects to") || reached {
				t.Errorf("%d %s: reached=%v %v", status, name, reached, err)
			}
		}
	}
}

func TestCheckTokenRecognizesVerifier(t *testing.T) {
	for _, c := range []struct {
		status     int
		body, want string // want: part of the error, empty for success
	}{
		{400, `{"error":"device_id, ueid (33 bytes, type 01), oemid (16 bytes) and secure_boot are required"}`, ""},
		{401, `{"error":"admin token is missing or wrong"}`, "wrong"},
		{200, `{}`, "no verifier"},
		{200, `<html>`, "no verifier"},
		{204, ``, "no verifier"},
		{400, `<html>`, "no verifier"},
		{400, `{"error":"Bad Request"}`, "no verifier"},
		{500, `{"error":"device_id, ueid, oemid, secure_boot"}`, "device_id"},
	} {
		v := Verifier{Token: "secret", URL: serve(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(c.status)
			w.Write([]byte(c.body))
		})}
		err := v.CheckToken()
		if (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%d %s: %v", c.status, c.body, err)
		}
	}
}
