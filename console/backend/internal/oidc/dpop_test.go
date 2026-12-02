package oidc

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"thomasdarimont.de/authz/pgauthzadm/oauthclient"
)

func claims(t *testing.T, jws string) map[string]any {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", jws)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

// The token exchange with a session key: the proof names the token
// endpoint, the server's nonce demand is answered once, and the answer
// says whether the token is bound.
func TestExchangeBound(t *testing.T) {
	var proofs []map[string]any
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_id") != "console-bff" || r.Form.Get("client_secret") != "s3cret" {
			http.Error(w, `{"error":"invalid_client"}`, 401)
			return
		}
		p := r.Header.Get("DPoP")
		if p == "" { // a bearer exchange
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "bearer-at", "token_type": "Bearer", "expires_in": 60})
			return
		}
		c := claims(t, p)
		proofs = append(proofs, c)
		if c["nonce"] != "n-1" {
			w.Header().Set("DPoP-Nonce", "n-1")
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"use_dpop_nonce"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "bound-at", "token_type": "DPoP", "expires_in": 60, "refresh_token": "rt"})
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), ClientID: "console-bff", ClientSecret: "s3cret", TokenURL: srv.URL + "/token"}
	key, _ := oauthclient.GenerateKey()

	tok, err := c.ExchangeBound(t.Context(), url.Values{"grant_type": {"authorization_code"}, "code": {"c"}}, key)
	if err != nil || !tok.Bound() || tok.AccessToken != "bound-at" {
		t.Fatalf("bound exchange: %+v %v", tok, err)
	}
	if len(proofs) != 2 || proofs[0]["htu"] != srv.URL+"/token" || proofs[0]["htm"] != "POST" || proofs[0]["ath"] != nil || proofs[1]["nonce"] != "n-1" {
		t.Fatalf("proofs = %v", proofs)
	}
	// The refresh reuses the nonce: one request.
	if tok, err = c.RefreshBound(t.Context(), "rt", key); err != nil || !tok.Bound() || len(proofs) != 3 {
		t.Fatalf("bound refresh: %+v %v (%d proofs)", tok, err, len(proofs))
	}
	// Without a key nothing changes.
	if tok, err = c.Exchange(t.Context(), url.Values{"grant_type": {"authorization_code"}, "code": {"c"}}); err != nil || tok.Bound() || len(proofs) != 3 {
		t.Fatalf("bearer exchange: %+v %v", tok, err)
	}
}
