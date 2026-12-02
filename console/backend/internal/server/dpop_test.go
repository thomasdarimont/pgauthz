package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"thomasdarimont.de/authz/pgauthzadm/oauthclient"
)

// How the console presents a person's token to pgauthzd: Bearer for a
// bearer session; the DPoP scheme with a proof for exactly this request
// when the session's token is bound to a key — including the repeat when
// pgauthzd asks for a nonce, with the body sent again.
func TestDoAsSession(t *testing.T) {
	type seen struct {
		auth, body string
		proof      map[string]any
		jwk        map[string]string
	}
	var got []seen
	wantNonce := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s := seen{auth: r.Header.Get("Authorization"), body: string(body)}
		if p := r.Header.Get("DPoP"); p != "" {
			parts := strings.Split(p, ".")
			var header struct {
				Typ string            `json:"typ"`
				JWK map[string]string `json:"jwk"`
			}
			raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
			_ = json.Unmarshal(raw, &header)
			s.jwk = header.JWK
			raw, _ = base64.RawURLEncoding.DecodeString(parts[1])
			_ = json.Unmarshal(raw, &s.proof)
		}
		got = append(got, s)
		if wantNonce != "" && (s.proof == nil || s.proof["nonce"] != wantNonce) {
			w.Header().Set("DPoP-Nonce", wantNonce)
			w.Header().Add("WWW-Authenticate", `DPoP realm="pgauthz", algs="ES256", error="use_dpop_nonce"`)
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte(`{"decision":true}`))
	}))
	defer srv.Close()
	s := &Server{}
	url := srv.URL + "/stores/demo/access/v1/evaluation?x=1"
	newReq := func() *http.Request {
		req, _ := http.NewRequest("POST", url, strings.NewReader(`{"action":{"name":"can_read"}}`))
		return req
	}

	// A bearer session.
	resp, err := s.doAsSession(srv.Client(), &session{accessToken: "at-1"}, newReq())
	if err != nil || resp.StatusCode != 200 || got[0].auth != "Bearer at-1" || got[0].proof != nil {
		t.Fatalf("bearer session: %v %+v", err, got)
	}
	resp.Body.Close()

	// A session whose token is bound to its key.
	key, _ := oauthclient.GenerateKey()
	se := &session{accessToken: "at-2", dpopKey: key}
	got = nil
	resp, err = s.doAsSession(srv.Client(), se, newReq())
	if err != nil || resp.StatusCode != 200 || len(got) != 1 {
		t.Fatalf("bound session: %v %+v", err, got)
	}
	resp.Body.Close()
	sum := sha256.Sum256([]byte("at-2"))
	p := got[0].proof
	if got[0].auth != "DPoP at-2" || p["htm"] != "POST" || p["htu"] != srv.URL+"/stores/demo/access/v1/evaluation" ||
		p["ath"] != base64.RawURLEncoding.EncodeToString(sum[:]) || oauthclient.Thumbprint(got[0].jwk) != key.Thumbprint() {
		t.Fatalf("bound request = %+v", got[0])
	}

	// pgauthzd starts asking for a nonce: one refusal, then the repeat with
	// the nonce and the same body; the next request needs no repeat.
	wantNonce = "nonce-1"
	got = nil
	resp, err = s.doAsSession(srv.Client(), se, newReq())
	if err != nil || resp.StatusCode != 200 || len(got) != 2 {
		t.Fatalf("nonce round: %v status=%v requests=%d", err, resp, len(got))
	}
	resp.Body.Close()
	if got[1].proof["nonce"] != "nonce-1" || got[1].body != got[0].body || got[1].body == "" || got[0].proof["jti"] == got[1].proof["jti"] {
		t.Fatalf("repeat = %+v", got)
	}
	got = nil
	resp, err = s.doAsSession(srv.Client(), se, newReq())
	if err != nil || resp.StatusCode != 200 || len(got) != 1 {
		t.Fatalf("after the nonce is known: %v requests=%d", err, len(got))
	}
	resp.Body.Close()
}

// The session key survives its trip through the sessions table.
func TestSessionKeyRoundTrip(t *testing.T) {
	key, _ := oauthclient.GenerateKey()
	pem, err := key.MarshalPEM()
	if err != nil {
		t.Fatal(err)
	}
	back, err := oauthclient.ParseKeyPEM(pem)
	if err != nil || back.Thumbprint() != key.Thumbprint() {
		t.Fatalf("round trip: %v", err)
	}
}

// A DPoP refusal from pgauthzd is logged with its reason; the person sees
// it only with ERROR_DETAILS_ENABLED.
func TestDPoPRefusalHint(t *testing.T) {
	resp := &http.Response{StatusCode: 401, Header: http.Header{}}
	resp.Header.Add("WWW-Authenticate", `DPoP realm="pgauthz", algs="ES256", error="invalid_token", error_description="a DPoP-bound access token and its proof are required"`)
	resp.Header.Set("X-Request-ID", "up-1")

	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)

	// Default: nothing for the person, the reason and the setting in the log.
	quiet := &Server{}
	if got := quiet.dpopRefusal(resp); got != "" {
		t.Fatalf("shown without ERROR_DETAILS_ENABLED: %q", got)
	}
	if l := logged.String(); !strings.Contains(l, "proof are required") || !strings.Contains(l, "DPOP_ENABLED=true") || !strings.Contains(l, "upstream_request_id=up-1") {
		t.Fatalf("log line = %q", l)
	}

	off := &Server{}
	off.cfg.ErrorDetailsEnabled = true
	if got := off.dpopRefusal(resp); !strings.Contains(got, "proof are required") || !strings.Contains(got, "DPOP_ENABLED=true") {
		t.Fatalf("details with the DPoP switch off = %q", got)
	}
	on := &Server{}
	on.cfg.ErrorDetailsEnabled, on.cfg.DPoPEnabled = true, true
	if got := on.dpopRefusal(resp); !strings.Contains(got, "sign in again") || strings.Contains(got, "set DPOP_ENABLED") {
		t.Fatalf("details with the DPoP switch on = %q", got)
	}

	// Not about DPoP: no hint and no log line.
	logged.Reset()
	plain := &http.Response{StatusCode: 401, Header: http.Header{"Www-Authenticate": {`Bearer realm="pgauthz"`, `DPoP realm="pgauthz", algs="ES256"`}}}
	if got := off.dpopRefusal(plain); got != "" || logged.Len() != 0 {
		t.Fatalf("plain 401: %q / %q", got, logged.String())
	}
	if got := off.dpopRefusal(&http.Response{StatusCode: 403, Header: resp.Header}); got != "" {
		t.Fatalf("hint for a 403 = %q", got)
	}
}
