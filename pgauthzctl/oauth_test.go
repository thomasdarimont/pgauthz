package main

// --token-url: the CLI obtains its own token (client credentials grant,
// private_key_jwt) and, with --dpop, binds it to a key of the run and
// proves it on every request.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func jwtPart(t *testing.T, jws string, n int) map[string]any {
	t.Helper()
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %q", jws)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[n])
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTokenURLWithPrivateKeyJWTAndDPoP(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	keyFile := filepath.Join(t.TempDir(), "client.pem")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var form map[string]string
	var tokenProof, apiAuth, apiProof string
	tokenType := "DPoP"
	as := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		form = map[string]string{}
		for k := range r.Form {
			form[k] = r.Form.Get(k)
		}
		tokenProof = r.Header.Get("DPoP")
		tt := tokenType
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at-1", "token_type": tt, "expires_in": 300})
	}))
	defer as.Close()
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		apiAuth, apiProof = r.Header.Get("Authorization"), r.Header.Get("DPoP")
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"source": "env", "revision": 3, "issuers": []any{}})
	}))
	defer api.Close()

	serverEnv(t, api.URL, "")
	args := []string{"--token-url", as.URL + "/token", "--client-id", "ci-runner", "--signing-key", keyFile,
		"--signing-key-id", "ci-1", "--scope", "authz-admin", "--resource", "authz-api", "--assertion-audience", "https://idp.example"}

	// With --dpop: the assertion authenticates the client, the token is
	// presented with the DPoP scheme and a proof for this request.
	out, err := capture(t, func() error { return cmdIssuersList(append([]string{"--dpop"}, args...)) })
	if err != nil || !strings.HasPrefix(out, "revision 3") {
		t.Fatalf("list with --dpop: %v %q", err, out)
	}
	if form["grant_type"] != "client_credentials" || form["client_id"] != "ci-runner" || form["scope"] != "authz-admin" || form["resource"] != "authz-api" ||
		form["client_assertion_type"] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
		t.Fatalf("token request = %v", form)
	}
	header, claims := jwtPart(t, form["client_assertion"], 0), jwtPart(t, form["client_assertion"], 1)
	if header["alg"] != "ES256" || header["kid"] != "ci-1" || claims["iss"] != "ci-runner" || claims["sub"] != "ci-runner" || claims["aud"] != "https://idp.example" || claims["jti"] == "" {
		t.Fatalf("client assertion: header=%v claims=%v", header, claims)
	}
	if h := jwtPart(t, tokenProof, 0); h["typ"] != "dpop+jwt" || h["jwk"] == nil {
		t.Fatalf("token endpoint proof header = %v", h)
	}
	if apiAuth != "DPoP at-1" {
		t.Fatalf("Authorization = %q", apiAuth)
	}
	proof := jwtPart(t, apiProof, 1)
	if proof["htm"] != "GET" || proof["htu"] != api.URL+"/pgauthz/v1/admin/issuers" || proof["ath"] == nil {
		t.Fatalf("API proof = %v", proof)
	}
	// The DPoP key is this run's, not the client's signing key.
	if a, b := jwtPart(t, apiProof, 0)["jwk"].(map[string]any)["x"], base64.RawURLEncoding.EncodeToString(priv.PublicKey.X.Bytes()); a == b {
		t.Fatal("the DPoP key must not be the client's signing key")
	}

	// Without --dpop: a bearer token, no proofs.
	tokenType = "Bearer"
	if _, err := capture(t, func() error { return cmdIssuersList(args) }); err != nil {
		t.Fatalf("list without --dpop: %v", err)
	}
	if apiAuth != "Bearer at-1" || apiProof != "" || tokenProof != "" {
		t.Fatalf("bearer run: auth=%q proof=%q tokenProof=%q", apiAuth, apiProof, tokenProof)
	}
	// --dpop against a server that answers with a bearer token is an error.
	if _, err := capture(t, func() error { return cmdIssuersList(append([]string{"--dpop"}, args...)) }); err == nil || !strings.Contains(err.Error(), "is DPoP enabled") {
		t.Fatalf("bearer answer to --dpop: %v", err)
	}

	// Flag combinations refused before any request.
	for want, bad := range map[string][]string{
		"use one":                {"--token", "x", "--token-url", as.URL, "--client-id", "c", "--signing-key", keyFile},
		"--dpop needs":           {"--token", "x", "--dpop"},
		"needs --client-id":      {"--token-url", as.URL},
		"reading --signing-key":  {"--token-url", as.URL, "--client-id", "c", "--signing-key", keyFile + ".missing"},
		"must be an http(s) URL": {"--token-url", "idp.example/token", "--client-id", "c", "--signing-key", keyFile},
	} {
		if _, err := capture(t, func() error { return cmdIssuersList(bad) }); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: want an error containing %q, got %v", bad, want, err)
		}
	}
}
