package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"thomasdarimont.de/authz/pgauthzadm/oauthclient"
	"thomasdarimont.de/authz/pgauthzd/internal/dpop"
)

const dpopTestURL = "http://example.com/access/v1/evaluation"

// dpopRig is a JWT middleware with one issuer whose signing key the test holds.
type dpopRig struct {
	t      *testing.T
	m      *JWTMiddleware
	issKey *ecdsa.PrivateKey
	client *oauthclient.Key
	served atomic.Int32
}

func newDPoPRig(t *testing.T, cfg JWTConfig, issuerMode string) *dpopRig {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Issuers = []IssuerConfig{{Issuer: "https://idp", Audience: "authz-api", JWKSFile: "x", DPoP: issuerMode}}
	m := NewJWTMiddleware(cfg)
	m.set.current().byIssuer["https://idp"].keys.Store("k1", &key.PublicKey)
	client, err := oauthclient.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return &dpopRig{t: t, m: m, issKey: key, client: client}
}

// token mints an access token; bound to the rig's client key when bound.
func (rig *dpopRig) token(bound bool) string {
	rig.t.Helper()
	claims := jwt.MapClaims{"iss": "https://idp", "sub": "svc", "aud": "authz-api", "exp": time.Now().Add(time.Hour).Unix()}
	if bound {
		claims["cnf"] = map[string]any{"jkt": rig.client.Thumbprint()}
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = "k1"
	s, err := tok.SignedString(rig.issKey)
	if err != nil {
		rig.t.Fatal(err)
	}
	return s
}

func (rig *dpopRig) proof(token string) string {
	rig.t.Helper()
	p, err := rig.client.Proof("POST", dpopTestURL, token, "", time.Now())
	if err != nil {
		rig.t.Fatal(err)
	}
	return p
}

func (rig *dpopRig) do(authorization string, proofs ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", dpopTestURL, strings.NewReader("{}"))
	req.Header.Set("Authorization", authorization)
	for _, p := range proofs {
		req.Header.Add("DPoP", p)
	}
	rec := httptest.NewRecorder()
	rig.m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rig.served.Add(1)
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, req)
	return rec
}

func challenges(rec *httptest.ResponseRecorder) string {
	return strings.Join(rec.Header().Values("WWW-Authenticate"), " | ")
}

func TestDPoPOptional(t *testing.T) {
	rig := newDPoPRig(t, JWTConfig{}, "") // the default mode

	// A plain bearer token is still a bearer token.
	if rec := rig.do("Bearer " + rig.token(false)); rec.Code != 200 {
		t.Fatalf("unbound bearer token: %d", rec.Code)
	}
	// A bound token with its proof.
	bound := rig.token(true)
	if rec := rig.do("DPoP "+bound, rig.proof(bound)); rec.Code != 200 {
		t.Fatalf("bound token with proof: %d %s", rec.Code, challenges(rec))
	}
	// The scheme name is case-insensitive.
	if rec := rig.do("dpop "+bound, rig.proof(bound)); rec.Code != 200 {
		t.Fatalf("lower-case scheme: %d %s", rec.Code, challenges(rec))
	}

	// The downgrade: a bound token presented as a bearer token.
	rec := rig.do("Bearer " + bound)
	if rec.Code != 401 || !strings.Contains(challenges(rec), `error="invalid_token"`) {
		t.Fatalf("bound token as Bearer: %d %s", rec.Code, challenges(rec))
	}
	// Both schemes are offered, Bearer first (clients reading one header).
	if got := rec.Header().Values("WWW-Authenticate"); len(got) != 2 || !strings.HasPrefix(got[0], "Bearer ") || !strings.HasPrefix(got[1], `DPoP realm="pgauthz", algs="ES256 `) {
		t.Fatalf("challenges = %q", got)
	}

	// The DPoP scheme with a token that is not bound to a key.
	unbound := rig.token(false)
	if rec := rig.do("DPoP "+unbound, rig.proof(unbound)); rec.Code != 401 || !strings.Contains(challenges(rec), "not bound") {
		t.Fatalf("unbound token as DPoP: %d %s", rec.Code, challenges(rec))
	}
	// No proof, two proofs, a proof for another token, a replayed proof.
	if rec := rig.do("DPoP " + bound); rec.Code != 401 || !strings.Contains(challenges(rec), `error="invalid_dpop_proof"`) {
		t.Fatalf("no proof: %d %s", rec.Code, challenges(rec))
	}
	if rec := rig.do("DPoP "+bound, rig.proof(bound), rig.proof(bound)); rec.Code != 401 {
		t.Fatalf("two proofs: %d", rec.Code)
	}
	if rec := rig.do("DPoP "+bound, rig.proof(rig.token(true)+"x")); rec.Code != 401 || !strings.Contains(challenges(rec), "ath") {
		t.Fatalf("proof for another token: %d %s", rec.Code, challenges(rec))
	}
	once := rig.proof(bound)
	if rec := rig.do("DPoP "+bound, once); rec.Code != 200 {
		t.Fatalf("first use: %d", rec.Code)
	}
	if rec := rig.do("DPoP "+bound, once); rec.Code != 401 || !strings.Contains(challenges(rec), "used before") {
		t.Fatalf("replay: %d %s", rec.Code, challenges(rec))
	}

	// A proof made by a key the token is not bound to.
	thief, _ := oauthclient.GenerateKey()
	stolen, _ := thief.Proof("POST", dpopTestURL, bound, "", time.Now())
	if rec := rig.do("DPoP "+bound, stolen); rec.Code != 401 || !strings.Contains(challenges(rec), `error="invalid_token"`) {
		t.Fatalf("foreign key: %d %s", rec.Code, challenges(rec))
	}
	if got := rig.served.Load(); got != 4 {
		t.Fatalf("the handler ran %d times, want 4", got)
	}
}

func TestDPoPRequired(t *testing.T) {
	rig := newDPoPRig(t, JWTConfig{DPoPMode: dpop.ModeRequired}, "")
	rec := rig.do("Bearer " + rig.token(false))
	if rec.Code != 401 {
		t.Fatalf("bearer token under required: %d", rec.Code)
	}
	// Only the DPoP scheme is offered.
	if got := rec.Header().Values("WWW-Authenticate"); len(got) != 1 || !strings.HasPrefix(got[0], "DPoP ") {
		t.Fatalf("challenges = %q", got)
	}
	bound := rig.token(true)
	if rec := rig.do("DPoP "+bound, rig.proof(bound)); rec.Code != 200 {
		t.Fatalf("bound token with proof: %d %s", rec.Code, challenges(rec))
	}
	// No token at all: the challenge still names DPoP only.
	req := httptest.NewRequest("POST", dpopTestURL, nil)
	none := httptest.NewRecorder()
	rig.m.Middleware(http.NotFoundHandler()).ServeHTTP(none, req)
	if got := none.Header().Values("WWW-Authenticate"); none.Code != 401 || len(got) != 1 || !strings.HasPrefix(got[0], "DPoP ") {
		t.Fatalf("no token: %d %q", none.Code, got)
	}
}

func TestDPoPOff(t *testing.T) {
	rig := newDPoPRig(t, JWTConfig{DPoPMode: dpop.ModeOff}, "")
	bound := rig.token(true)
	// The scheme is not understood; the binding is ignored, as before DPoP.
	rec := rig.do("DPoP "+bound, rig.proof(bound))
	if got := rec.Header().Values("WWW-Authenticate"); rec.Code != 401 || len(got) != 1 || got[0] != `Bearer realm="pgauthz"` {
		t.Fatalf("DPoP scheme under off: %d %q", rec.Code, got)
	}
	if rec := rig.do("Bearer " + bound); rec.Code != 200 {
		t.Fatalf("bearer under off: %d", rec.Code)
	}
}

// The issuer's own mode wins over the instance's, in both directions.
func TestDPoPIssuerOverride(t *testing.T) {
	strict := newDPoPRig(t, JWTConfig{DPoPMode: dpop.ModeOptional}, dpop.ModeRequired)
	if rec := strict.do("Bearer " + strict.token(false)); rec.Code != 401 {
		t.Fatalf("issuer requires DPoP, bearer token got %d", rec.Code)
	}
	lax := newDPoPRig(t, JWTConfig{DPoPMode: dpop.ModeRequired}, dpop.ModeOptional)
	if rec := lax.do("Bearer " + lax.token(false)); rec.Code != 200 {
		t.Fatalf("issuer makes DPoP optional, bearer token got %d", rec.Code)
	}
}

// The htu is checked against the configured base URLs when there are any —
// not against a Host header the caller chose.
func TestDPoPBaseURLs(t *testing.T) {
	rig := newDPoPRig(t, JWTConfig{DPoPBaseURLs: []string{"https://pdp.example/authz/", "https://admin.pdp.example:8443"}}, "")
	bound := rig.token(true)
	for _, u := range []string{"https://pdp.example/authz/access/v1/evaluation", "https://admin.pdp.example:8443/access/v1/evaluation"} {
		p, _ := rig.client.Proof("POST", u, bound, "", time.Now())
		if rec := rig.do("DPoP "+bound, p); rec.Code != 200 {
			t.Fatalf("%s: %d %s", u, rec.Code, challenges(rec))
		}
	}
	// The request's own host no longer counts.
	if rec := rig.do("DPoP "+bound, rig.proof(bound)); rec.Code != 401 || !strings.Contains(challenges(rec), "htu") {
		t.Fatalf("request host with base URLs configured: %d %s", rec.Code, challenges(rec))
	}
}

// Behind a TLS-terminating proxy the htu is the proxy's URL, when its
// headers are trusted.
func TestDPoPForwardedHeaders(t *testing.T) {
	rig := newDPoPRig(t, JWTConfig{TrustForwardedHeaders: true}, "")
	bound := rig.token(true)
	p, _ := rig.client.Proof("POST", "https://public.example/access/v1/evaluation", bound, "", time.Now())
	req := httptest.NewRequest("POST", dpopTestURL, nil)
	req.Header.Set("Authorization", "DPoP "+bound)
	req.Header.Set("DPoP", p)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "public.example")
	rec := httptest.NewRecorder()
	rig.m.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})).ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("forwarded: %d %s", rec.Code, challenges(rec))
	}
}

// PS256 and EdDSA access tokens verify; JWT_SIGNING_ALGS narrows the set
// (a FAPI 2.0 deployment drops RS256 although the key could verify it).
func TestSigningAlgorithms(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)

	// The keys come from a JWKS file, so the OKP parsing is exercised too.
	rsaJWK, _ := oauthclient.NewKey(rsaKey)
	rj := rsaJWK.PublicJWK()
	jwks := map[string]any{"keys": []map[string]string{
		{"kid": "rsa", "kty": "RSA", "n": rj["n"], "e": rj["e"]},
		{"kid": "ed", "kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(edPub)},
		{"kid": "x448", "kty": "OKP", "crv": "Ed448", "x": "AAAA"}, // skipped
	}}
	raw, _ := json.Marshal(jwks)
	file := filepath.Join(t.TempDir(), "jwks.json")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	mint := func(method jwt.SigningMethod, kid string, key any) string {
		tok := jwt.NewWithClaims(method, jwt.MapClaims{"iss": "https://idp", "sub": "svc", "aud": "authz-api", "exp": time.Now().Add(time.Hour).Unix()})
		tok.Header["kid"] = kid
		s, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	issuer := []IssuerConfig{{Issuer: "https://idp", Audience: "authz-api", JWKSFile: file}}

	all := NewJWTMiddleware(JWTConfig{Issuers: issuer})
	for name, tok := range map[string]string{
		"RS256": mint(jwt.SigningMethodRS256, "rsa", rsaKey),
		"PS256": mint(jwt.SigningMethodPS256, "rsa", rsaKey),
		"PS384": mint(jwt.SigningMethodPS384, "rsa", rsaKey),
		"EdDSA": mint(jwt.SigningMethodEdDSA, "ed", edPriv),
	} {
		if _, err := all.verifyToken(tok); err != nil {
			t.Errorf("%s refused by default: %v", name, err)
		}
	}
	if _, err := all.verifyToken(mint(jwt.SigningMethodEdDSA, "x448", edPriv)); err == nil {
		t.Error("a token naming the skipped key must be refused")
	}

	fapi := NewJWTMiddleware(JWTConfig{Issuers: issuer, SigningAlgs: []string{"PS256", "ES256", "EdDSA"}})
	if _, err := fapi.verifyToken(mint(jwt.SigningMethodPS256, "rsa", rsaKey)); err != nil {
		t.Errorf("PS256 refused under the FAPI set: %v", err)
	}
	if _, err := fapi.verifyToken(mint(jwt.SigningMethodEdDSA, "ed", edPriv)); err != nil {
		t.Errorf("EdDSA refused under the FAPI set: %v", err)
	}
	for name, tok := range map[string]string{
		"RS256": mint(jwt.SigningMethodRS256, "rsa", rsaKey),
		"PS384": mint(jwt.SigningMethodPS384, "rsa", rsaKey),
	} {
		if _, err := fapi.verifyToken(tok); err == nil {
			t.Errorf("%s accepted although not in JWT_SIGNING_ALGS", name)
		}
	}
}

// End to end with the client library: a confidential client authenticates
// to an authorization server with private_key_jwt, receives a DPoP-bound
// token, and calls a pgauthzd that requires DPoP and server nonces. Both
// servers demand a nonce first, so both retry paths run.
func TestPrivateKeyJWTAndDPoPRoundTrip(t *testing.T) {
	issKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	clientPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	clientKey, _ := oauthclient.NewKey(clientPriv) // PS256
	clientKey.KeyID = "client-key-1"
	dpopKey, _ := oauthclient.GenerateKey()

	// The authorization server.
	var tokenCalls, assertionsSeen atomic.Int32
	var as *httptest.Server
	as = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		fail := func(code string) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
		}
		if err := r.ParseForm(); err != nil || r.Form.Get("grant_type") != "client_credentials" ||
			r.Form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
			r.Form.Get("scope") != "authz" || r.Form.Get("resource") != "authz-api" {
			fail("invalid_request")
			return
		}
		// private_key_jwt: signed by the registered key, about this client, for this server.
		assertion, err := jwt.Parse(r.Form.Get("client_assertion"), func(tok *jwt.Token) (any, error) {
			if tok.Header["kid"] != "client-key-1" {
				return nil, jwt.ErrTokenUnverifiable
			}
			return &clientPriv.PublicKey, nil
		}, jwt.WithValidMethods([]string{"PS256"}), jwt.WithIssuer("pgauthzctl"), jwt.WithSubject("pgauthzctl"),
			jwt.WithAudience(as.URL+"/token"), jwt.WithExpirationRequired())
		if err != nil || !assertion.Valid {
			fail("invalid_client")
			return
		}
		assertionsSeen.Add(1)
		// The DPoP proof names the key to bind the token to; first a nonce.
		var claims jwt.MapClaims
		proof, _, err := jwt.NewParser().ParseUnverified(r.Header.Get("DPoP"), &claims)
		if err != nil {
			fail("invalid_dpop_proof")
			return
		}
		if claims["nonce"] != "as-nonce-1" {
			w.Header().Set("DPoP-Nonce", "as-nonce-1")
			fail("use_dpop_nonce")
			return
		}
		jwk := map[string]string{}
		for k, v := range proof.Header["jwk"].(map[string]any) {
			jwk[k], _ = v.(string)
		}
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": "https://idp", "sub": "pgauthzctl", "azp": "pgauthzctl", "aud": "authz-api",
			"exp": time.Now().Add(5 * time.Minute).Unix(), "cnf": map[string]any{"jkt": oauthclient.Thumbprint(jwk)},
		})
		tok.Header["kid"] = "k1"
		signed, _ := tok.SignedString(issKey)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": signed, "token_type": "DPoP", "expires_in": 300})
	}))
	defer as.Close()

	// The resource server: DPoP required, nonces on.
	var served, refused atomic.Int32
	var rsURL atomic.Value
	rsURL.Store("")
	var mw *JWTMiddleware
	rs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &statusWriter{ResponseWriter: w, status: 200}
		mw.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			served.Add(1)
			body, _ := io.ReadAll(r.Body)
			_, _ = w.Write(append([]byte(ClientFromContext(r.Context())+":"), body...))
		})).ServeHTTP(rec, r)
		if rec.status == 401 {
			refused.Add(1)
		}
	}))
	defer rs.Close()
	mw = NewJWTMiddleware(JWTConfig{
		Issuers:      []IssuerConfig{{Issuer: "https://idp", Audience: "authz-api", JWKSFile: "x"}},
		DPoPMode:     dpop.ModeRequired,
		DPoP:         dpop.New(dpop.Config{NonceKeys: []string{strings.Repeat("k", 32)}}),
		DPoPBaseURLs: []string{rs.URL},
	})
	mw.set.current().byIssuer["https://idp"].keys.Store("k1", &issKey.PublicKey)

	src, err := oauthclient.NewTokenSource(oauthclient.Config{
		TokenURL: as.URL + "/token", ClientID: "pgauthzctl", ClientKey: clientKey, DPoPKey: dpopKey,
		Scope: "authz", Resource: "authz-api",
	})
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &oauthclient.Transport{Source: src}}

	post := func(body string) string {
		t.Helper()
		resp, err := hc.Post(rs.URL+"/pgauthz/v1/admin/issuers?x=1", "application/json", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("status %d: %s (%s)", resp.StatusCode, out, resp.Header.Values("WWW-Authenticate"))
		}
		return string(out)
	}
	// The first call: token endpoint twice (nonce), resource twice (nonce);
	// the body is sent again on the retry.
	if got := post(`{"n":1}`); got != `pgauthzctl:{"n":1}` {
		t.Fatalf("first answer = %q", got)
	}
	if tokenCalls.Load() != 2 || assertionsSeen.Load() != 2 || refused.Load() != 1 || served.Load() != 1 {
		t.Fatalf("after the first call: token=%d assertions=%d refused=%d served=%d", tokenCalls.Load(), assertionsSeen.Load(), refused.Load(), served.Load())
	}
	// Afterwards: the token is cached, the nonce known — one request each.
	for i := 0; i < 3; i++ {
		post(`{"n":2}`)
	}
	if tokenCalls.Load() != 2 || refused.Load() != 1 || served.Load() != 4 {
		t.Fatalf("after four calls: token=%d refused=%d served=%d", tokenCalls.Load(), refused.Load(), served.Load())
	}

	// A bearer-only authorization server answer is refused by the client
	// rather than silently dropping the sender constraint.
	bearerAS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "token_type": "Bearer", "expires_in": 60})
	}))
	defer bearerAS.Close()
	src2, _ := oauthclient.NewTokenSource(oauthclient.Config{TokenURL: bearerAS.URL, ClientID: "c", ClientKey: clientKey, DPoPKey: dpopKey})
	if _, err := src2.Token(t.Context()); err == nil || !strings.Contains(err.Error(), "DPoP") {
		t.Fatalf("a Bearer answer to a DPoP request must be an error, got %v", err)
	}
}

type failingProofStore struct{}

func (failingProofStore) SeenProof(context.Context, string, time.Time) (bool, error) {
	return false, errors.New("state store down")
}

// A shared replay store that does not answer is a 503 with Retry-After —
// never an accepted request, and not a 401 the client would act on.
func TestDPoPStateStoreUnavailable(t *testing.T) {
	rig := newDPoPRig(t, JWTConfig{DPoP: dpop.New(dpop.Config{Shared: failingProofStore{}})}, "")
	bound := rig.token(true)
	rec := rig.do("DPoP "+bound, rig.proof(bound))
	if rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Retry-After") == "" || len(rec.Header().Values("WWW-Authenticate")) != 0 {
		t.Fatalf("store down: %d %v", rec.Code, rec.Header())
	}
	if rig.served.Load() != 0 {
		t.Fatal("the handler must not run")
	}
	// Bearer tokens do not need the store.
	if rec := rig.do("Bearer " + rig.token(false)); rec.Code != 200 {
		t.Fatalf("bearer token with the store down: %d", rec.Code)
	}
}

// A binding row tightens its issuer's mode, never loosens it, and the mode
// follows the issuer set: a reload that brings a stricter row applies to the
// next request.
func TestDPoPBindingRowTightens(t *testing.T) {
	set := newIssuerSet([]IssuerConfig{
		{Issuer: "https://env-required", DPoP: "required", BindingDPoP: "optional"},
		{Issuer: "https://env-off", DPoP: "off", BindingDPoP: "optional"},
		{Issuer: "https://row-only", BindingDPoP: "required"},
		{Issuer: "https://nothing"},
	}, 1, nil)
	for iss, want := range map[string]map[string]string{
		"https://env-required": {"optional": "required", "off": "required"},
		"https://env-off":      {"optional": "optional", "required": "optional"}, // the environment's off, tightened by the row
		"https://row-only":     {"optional": "required", "off": "required", "required": "required"},
		"https://nothing":      {"optional": "optional", "off": "off", "required": "required"},
		"https://unknown":      {"optional": "optional"},
	} {
		for instance, mode := range want {
			if got := set.dpopMode(iss, instance); got != mode {
				t.Errorf("%s on a %s instance: %q, want %q", iss, instance, got, mode)
			}
		}
	}

	rig := newDPoPRig(t, JWTConfig{}, "") // optional instance, no modes on the issuer
	if rec := rig.do("Bearer " + rig.token(false)); rec.Code != 200 {
		t.Fatalf("before the row: %d", rec.Code)
	}
	// The binding row now asks for DPoP (ISSUERS_SOURCE=env+db reload).
	rig.m.set.Replace([]IssuerConfig{{Issuer: "https://idp", Audience: "authz-api", JWKSFile: "x", BindingDPoP: "required"}}, 2)
	if rec := rig.do("Bearer " + rig.token(false)); rec.Code != 401 || !strings.Contains(challenges(rec), "required") {
		t.Fatalf("after the row: %d %s", rec.Code, challenges(rec))
	}
	bound := rig.token(true)
	if rec := rig.do("DPoP "+bound, rig.proof(bound)); rec.Code != 200 {
		t.Fatalf("bound token after the row: %d %s", rec.Code, challenges(rec))
	}
	// The row is removed: back to the instance's mode.
	rig.m.set.Replace([]IssuerConfig{{Issuer: "https://idp", Audience: "authz-api", JWKSFile: "x"}}, 3)
	if rec := rig.do("Bearer " + rig.token(false)); rec.Code != 200 {
		t.Fatalf("after the row is gone: %d", rec.Code)
	}
}
