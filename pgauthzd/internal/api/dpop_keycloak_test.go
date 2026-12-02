package api

// Interoperability with a real authorization server: Keycloak issues
// DPoP-bound access tokens to a client that authenticates with
// private_key_jwt, and the JWT middleware accepts them with their proofs.
//
// Skipped unless KEYCLOAK_DPOP_TEST_URL names a Keycloak the test may
// configure (it creates and deletes its own realm; admin credentials from
// KEYCLOAK_DPOP_TEST_ADMIN / _PASSWORD, default admin/admin).
// tests/test-dpop-keycloak.sh starts a throwaway one and runs this.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"thomasdarimont.de/authz/pgauthzadm/oauthclient"
	"thomasdarimont.de/authz/pgauthzd/internal/dpop"
)

type keycloakAdmin struct {
	t     *testing.T
	base  string
	token string
}

func (k *keycloakAdmin) call(method, path string, body any, wantStatus ...int) []byte {
	k.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, k.base+path, rd)
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		k.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	for _, s := range wantStatus {
		if resp.StatusCode == s {
			return out
		}
	}
	k.t.Fatalf("%s %s: status %d: %s", method, path, resp.StatusCode, out)
	return nil
}

func TestKeycloakDPoPInterop(t *testing.T) {
	base := strings.TrimRight(os.Getenv("KEYCLOAK_DPOP_TEST_URL"), "/")
	if base == "" {
		t.Skip("KEYCLOAK_DPOP_TEST_URL is not set (tests/test-dpop-keycloak.sh runs this against a throwaway Keycloak)")
	}
	adminUser, adminPass := os.Getenv("KEYCLOAK_DPOP_TEST_ADMIN"), os.Getenv("KEYCLOAK_DPOP_TEST_PASSWORD")
	if adminUser == "" {
		adminUser, adminPass = "admin", "admin"
	}

	// An admin token (the bootstrap admin, password grant on admin-cli).
	resp, err := http.PostForm(base+"/realms/master/protocol/openid-connect/token", url.Values{
		"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {adminUser}, "password": {adminPass}})
	if err != nil {
		t.Fatal(err)
	}
	var adminTok struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&adminTok)
	resp.Body.Close()
	if adminTok.AccessToken == "" {
		t.Fatalf("no admin token from Keycloak (status %d)", resp.StatusCode)
	}
	kc := &keycloakAdmin{t: t, base: base, token: adminTok.AccessToken}

	realm := fmt.Sprintf("pgauthz-dpop-%d", time.Now().UnixNano())
	kc.call("POST", "/admin/realms", map[string]any{"realm": realm, "enabled": true}, 201)
	defer kc.call("DELETE", "/admin/realms/"+realm, nil, 204)
	issuer := base + "/realms/" + realm
	tokenURL := issuer + "/protocol/openid-connect/token"

	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)

	for _, tc := range []struct {
		name       string
		clientKey  crypto.Signer // signs the client assertion
		dpopKey    crypto.Signer
		tokenAlg   string // the access token's signature algorithm
		acceptAlgs []string
	}{
		{name: "ES256 everywhere", clientKey: ecKey, dpopKey: mustEC(t), tokenAlg: "ES256", acceptAlgs: []string{"PS256", "ES256", "EdDSA"}},
		{name: "PS256 assertion and token, EdDSA proof", clientKey: rsaKey, dpopKey: edKey, tokenAlg: "PS256", acceptAlgs: []string{"PS256", "ES256", "EdDSA"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientKey, err := oauthclient.NewKey(tc.clientKey)
			if err != nil {
				t.Fatal(err)
			}
			clientKey.KeyID = "it-key"
			dpopKey, err := oauthclient.NewKey(tc.dpopKey)
			if err != nil {
				t.Fatal(err)
			}
			clientID := "pgauthz-it-" + strings.ToLower(tc.tokenAlg)

			// The client: private_key_jwt with its key registered as a JWKS,
			// service account on, access tokens DPoP-bound and signed with
			// tokenAlg, the API's audience added by a mapper.
			jwk := map[string]string{"kid": "it-key", "use": "sig", "alg": clientKey.Alg()}
			for k, v := range clientKey.PublicJWK() {
				jwk[k] = v
			}
			jwks, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
			kc.call("POST", "/admin/realms/"+realm+"/clients", map[string]any{
				"clientId": clientID, "enabled": true, "publicClient": false,
				"standardFlowEnabled": false, "serviceAccountsEnabled": true,
				"clientAuthenticatorType": "client-jwt",
				"attributes": map[string]string{
					"use.jwks.string":                  "true",
					"jwks.string":                      string(jwks),
					"token.endpoint.auth.signing.alg":  clientKey.Alg(),
					"dpop.bound.access.tokens":         "true",
					"access.token.signed.response.alg": tc.tokenAlg,
				},
				"protocolMappers": []any{map[string]any{
					"name": "authz-api-audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
					"config": map[string]string{"included.custom.audience": "authz-api", "access.token.claim": "true"},
				}},
			}, 201)

			// The resource server: DPoP required, the FAPI algorithm set,
			// keys fetched from Keycloak's JWKS endpoint.
			var mw *JWTMiddleware
			var seenClaims jwt.MapClaims
			rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mw.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					seenClaims = ClaimsFromContext(r.Context())
					_, _ = w.Write([]byte("ok " + ClientFromContext(r.Context())))
				})).ServeHTTP(w, r)
			}))
			defer rs.Close()
			mw = NewJWTMiddleware(JWTConfig{
				Issuers:      []IssuerConfig{{Issuer: issuer, Audience: "authz-api", JWKSURL: issuer + "/protocol/openid-connect/certs"}},
				SigningAlgs:  tc.acceptAlgs,
				DPoPMode:     dpop.ModeRequired,
				DPoP:         dpop.New(dpop.Config{NonceKeys: []string{strings.Repeat("k", 32)}}),
				DPoPBaseURLs: []string{rs.URL},
			})

			src, err := oauthclient.NewTokenSource(oauthclient.Config{
				TokenURL: tokenURL, ClientID: clientID, ClientKey: clientKey, DPoPKey: dpopKey,
				AssertionAudience: issuer,
			})
			if err != nil {
				t.Fatal(err)
			}
			tok, err := src.Token(t.Context())
			if err != nil {
				t.Fatalf("Keycloak refused the token request: %v", err)
			}
			if tok.Type != "DPoP" {
				t.Fatalf("token type = %q", tok.Type)
			}

			hc := &http.Client{Transport: &oauthclient.Transport{Source: src}}
			for i := 0; i < 2; i++ { // the second call reuses token and nonce
				resp, err := hc.Post(rs.URL+"/access/v1/evaluation?trace=1", "application/json", strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 || string(body) != "ok "+clientID {
					t.Fatalf("call %d: %d %q %q", i, resp.StatusCode, body, resp.Header.Values("WWW-Authenticate"))
				}
			}
			// What Keycloak issued is what the middleware checked against.
			cnf, _ := seenClaims["cnf"].(map[string]any)
			if cnf["jkt"] != dpopKey.Thumbprint() {
				t.Fatalf("cnf.jkt = %v, the DPoP key's thumbprint is %s", cnf["jkt"], dpopKey.Thumbprint())
			}
			var header struct {
				Alg string `json:"alg"`
			}
			_, parts, _ := jwt.NewParser().ParseUnverified(tok.AccessToken, jwt.MapClaims{})
			raw, _ := jwt.NewParser().DecodeSegment(parts[0])
			_ = json.Unmarshal(raw, &header)
			if header.Alg != tc.tokenAlg {
				t.Fatalf("the access token is signed with %s, want %s", header.Alg, tc.tokenAlg)
			}

			// The stolen-token cases: as a bearer token, and with a proof of
			// a key the token is not bound to.
			plain := func(authorization, proof string) (int, string) {
				req, _ := http.NewRequest("POST", rs.URL+"/access/v1/evaluation", strings.NewReader("{}"))
				req.Header.Set("Authorization", authorization)
				if proof != "" {
					req.Header.Set("DPoP", proof)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				return resp.StatusCode, strings.Join(resp.Header.Values("WWW-Authenticate"), " | ")
			}
			if code, ch := plain("Bearer "+tok.AccessToken, ""); code != 401 {
				t.Fatalf("the bound token as Bearer: %d %s", code, ch)
			}
			thief, _ := oauthclient.GenerateKey()
			nonce := mw.cfg.DPoP.Nonce()
			stolen, _ := thief.Proof("POST", rs.URL+"/access/v1/evaluation", tok.AccessToken, nonce, time.Now())
			if code, ch := plain("DPoP "+tok.AccessToken, stolen); code != 401 || !strings.Contains(ch, "not the key") {
				t.Fatalf("a foreign key's proof: %d %s", code, ch)
			}

			// A resource server limited to another algorithm refuses the token.
			other := "ES256"
			if tc.tokenAlg == "ES256" {
				other = "PS256"
			}
			narrow := NewJWTMiddleware(JWTConfig{
				Issuers:     []IssuerConfig{{Issuer: issuer, Audience: "authz-api", JWKSURL: issuer + "/protocol/openid-connect/certs"}},
				SigningAlgs: []string{other},
			})
			if _, err := narrow.verifyToken(tok.AccessToken); err == nil {
				t.Fatalf("a %s token passed a middleware that accepts %s only", tc.tokenAlg, other)
			}
		})
	}
}

func mustEC(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}
