package dpop

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"thomasdarimont.de/authz/pgauthzadm/oauthclient"
)

const (
	testURL   = "https://pdp.example/access/v1/evaluation"
	testToken = "header.payload.signature"
)

type fixture struct {
	t   *testing.T
	now time.Time
	v   *Verifier
	key *oauthclient.Key
}

func newFixture(t *testing.T, cfg Config) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Unix(1_800_000_000, 0)}
	cfg.Now = func() time.Time { return f.now }
	f.v = New(cfg)
	key, err := oauthclient.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f.key = key
	return f
}

func (f *fixture) proof(method, url, token, nonce string) string {
	f.t.Helper()
	p, err := f.key.Proof(method, url, token, nonce, f.now)
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func (f *fixture) request(proof string) Request {
	return Request{Proof: proof, Method: "POST", URLs: []string{testURL}, AccessToken: testToken, JKT: f.key.Thumbprint()}
}

func wantError(t *testing.T, err error, code, reason, contains string) {
	t.Helper()
	var de *Error
	if !errors.As(err, &de) {
		t.Fatalf("want a dpop error %s/%s, got %v", code, reason, err)
	}
	if de.Code != code || de.Reason != reason || !strings.Contains(de.Detail, contains) {
		t.Fatalf("want %s/%s containing %q, got %s/%s: %s", code, reason, contains, de.Code, de.Reason, de.Detail)
	}
}

func TestVerifyAcceptsAValidProofOnce(t *testing.T) {
	f := newFixture(t, Config{})
	proof := f.proof("POST", testURL+"?trace=1", testToken, "")
	res, err := f.v.Verify(f.request(proof))
	if err != nil {
		t.Fatalf("valid proof refused: %v", err)
	}
	if res.JKT != f.key.Thumbprint() {
		t.Fatalf("jkt = %s", res.JKT)
	}
	// The same proof again is a replay.
	_, err = f.v.Verify(f.request(proof))
	wantError(t, err, "invalid_dpop_proof", "replay", "used before")
}

func TestVerifyURLNormalisation(t *testing.T) {
	f := newFixture(t, Config{})
	// Scheme and host compare case-insensitively, the default port is dropped.
	if _, err := f.v.Verify(f.request(f.proof("POST", "HTTPS://PDP.example:443/access/v1/evaluation", testToken, ""))); err != nil {
		t.Fatalf("normalised htu refused: %v", err)
	}
	// One of several configured base URLs is enough.
	req := f.request(f.proof("POST", "https://admin.example:8443/access/v1/evaluation", testToken, ""))
	req.URLs = []string{testURL, "https://admin.example:8443/access/v1/evaluation"}
	if _, err := f.v.Verify(req); err != nil {
		t.Fatalf("second base URL refused: %v", err)
	}
}

func TestVerifyRefusals(t *testing.T) {
	f := newFixture(t, Config{})
	other, _ := oauthclient.GenerateKey()

	cases := []struct {
		name                   string
		mutate                 func(*Request)
		proof                  func() string
		code, reason, contains string
	}{
		{name: "wrong method", proof: func() string { return f.proof("GET", testURL, testToken, "") },
			code: "invalid_dpop_proof", reason: "proof", contains: "htm"},
		{name: "wrong path", proof: func() string { return f.proof("POST", "https://pdp.example/access/v1/evaluations", testToken, "") },
			code: "invalid_dpop_proof", reason: "proof", contains: "htu"},
		{name: "wrong host", proof: func() string { return f.proof("POST", "https://other.example/access/v1/evaluation", testToken, "") },
			code: "invalid_dpop_proof", reason: "proof", contains: "htu"},
		{name: "wrong scheme", proof: func() string { return f.proof("POST", "http://pdp.example/access/v1/evaluation", testToken, "") },
			code: "invalid_dpop_proof", reason: "proof", contains: "htu"},
		{name: "another access token", proof: func() string { return f.proof("POST", testURL, "some.other.token", "") },
			code: "invalid_dpop_proof", reason: "proof", contains: "ath"},
		{name: "no access token hash", proof: func() string { return f.proof("POST", testURL, "", "") },
			code: "invalid_dpop_proof", reason: "proof", contains: "ath"},
		{name: "token bound to another key", proof: func() string { return f.proof("POST", testURL, testToken, "") },
			mutate: func(r *Request) { r.JKT = other.Thumbprint() },
			code:   "invalid_token", reason: "binding", contains: "not the key"},
		{name: "unbound token", proof: func() string { return f.proof("POST", testURL, testToken, "") },
			mutate: func(r *Request) { r.JKT = "" },
			code:   "invalid_token", reason: "binding", contains: "not bound"},
		{name: "no proof", proof: func() string { return "" },
			code: "invalid_dpop_proof", reason: "proof", contains: "no DPoP proof"},
		{name: "garbage", proof: func() string { return "not-a-jwt" },
			code: "invalid_dpop_proof", reason: "proof", contains: ""},
		{name: "stale", proof: func() string {
			p, _ := f.key.Proof("POST", testURL, testToken, "", f.now.Add(-2*time.Minute))
			return p
		}, code: "invalid_dpop_proof", reason: "proof", contains: "older than"},
		{name: "from the future", proof: func() string {
			p, _ := f.key.Proof("POST", testURL, testToken, "", f.now.Add(time.Minute))
			return p
		}, code: "invalid_dpop_proof", reason: "proof", contains: "future"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := f.request(tc.proof())
			if tc.mutate != nil {
				tc.mutate(&req)
			}
			_, err := f.v.Verify(req)
			wantError(t, err, tc.code, tc.reason, tc.contains)
		})
	}
}

// signProof builds a proof by hand, for the cases a well-behaved client
// never produces.
func signProof(t *testing.T, method jwt.SigningMethod, key any, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	for k, v := range header {
		tok.Header[k] = v
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestVerifyRefusesMalformedHeaders(t *testing.T) {
	f := newFixture(t, Config{})
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ck, _ := oauthclient.NewKey(priv)
	jwk := map[string]any{}
	for k, v := range ck.PublicJWK() {
		jwk[k] = v
	}
	claims := func() jwt.MapClaims {
		return jwt.MapClaims{"jti": "j-" + time.Now().String(), "htm": "POST", "htu": testURL, "iat": f.now.Unix(),
			"ath": "x"}
	}
	req := func(proof string) Request {
		return Request{Proof: proof, Method: "POST", URLs: []string{testURL}, AccessToken: testToken, JKT: ck.Thumbprint()}
	}

	// typ must be dpop+jwt: an ordinary JWT signed by the same key is no proof.
	_, err := f.v.Verify(req(signProof(t, jwt.SigningMethodES256, priv, map[string]any{"typ": "JWT", "jwk": jwk}, claims())))
	wantError(t, err, "invalid_dpop_proof", "proof", "typ")

	// The public key must be in the header.
	_, err = f.v.Verify(req(signProof(t, jwt.SigningMethodES256, priv, map[string]any{"typ": "dpop+jwt"}, claims())))
	wantError(t, err, "invalid_dpop_proof", "proof", "jwk")

	// Private key material in the header is refused.
	withD := map[string]any{"d": "AAAA"}
	for k, v := range jwk {
		withD[k] = v
	}
	_, err = f.v.Verify(req(signProof(t, jwt.SigningMethodES256, priv, map[string]any{"typ": "dpop+jwt", "jwk": withD}, claims())))
	wantError(t, err, "invalid_dpop_proof", "proof", "private key")

	// A symmetric algorithm is never acceptable.
	_, err = f.v.Verify(req(signProof(t, jwt.SigningMethodHS256, []byte("secret-secret-secret-secret-secret"),
		map[string]any{"typ": "dpop+jwt", "jwk": map[string]any{"kty": "oct", "k": "c2VjcmV0"}}, claims())))
	wantError(t, err, "invalid_dpop_proof", "proof", "")

	// A key that did not sign the proof.
	otherPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, err = f.v.Verify(req(signProof(t, jwt.SigningMethodES256, otherPriv, map[string]any{"typ": "dpop+jwt", "jwk": jwk}, claims())))
	wantError(t, err, "invalid_dpop_proof", "proof", "")
}

// RS256 is supported but not in the default allow-list; PS256 is.
func TestVerifyAlgorithmAllowList(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ck, _ := oauthclient.NewKey(priv)
	jwk := map[string]any{}
	for k, v := range ck.PublicJWK() {
		jwk[k] = v
	}
	f := newFixture(t, Config{})
	rs := func() string {
		// ath of testToken
		p, _ := ck.Proof("POST", testURL, testToken, "", f.now)
		claims := jwt.MapClaims{}
		_, _, _ = jwt.NewParser().ParseUnverified(p, claims)
		claims["jti"] = "rs-" + time.Now().String()
		return signProof(t, jwt.SigningMethodRS256, priv, map[string]any{"typ": "dpop+jwt", "jwk": jwk}, claims)
	}
	req := func(proof string) Request {
		return Request{Proof: proof, Method: "POST", URLs: []string{testURL}, AccessToken: testToken, JKT: ck.Thumbprint()}
	}
	if _, err := f.v.Verify(req(rs())); err == nil {
		t.Fatal("RS256 must not be accepted by default")
	}
	ps, _ := ck.Proof("POST", testURL, testToken, "", f.now)
	if _, err := f.v.Verify(req(ps)); err != nil {
		t.Fatalf("PS256 refused: %v", err)
	}
	withRS := newFixture(t, Config{Algs: []string{"RS256"}})
	if _, err := withRS.v.Verify(req(rs())); err != nil {
		t.Fatalf("RS256 refused although allowed: %v", err)
	}
}

func TestNonces(t *testing.T) {
	keyA, keyB := strings.Repeat("a", 32), strings.Repeat("b", 32)
	f := newFixture(t, Config{NonceKeys: []string{keyA}, NonceTTL: time.Minute})

	// Without a nonce the client is told to use one.
	_, err := f.v.Verify(f.request(f.proof("POST", testURL, testToken, "")))
	wantError(t, err, "use_dpop_nonce", "nonce", "")
	_, err = f.v.Verify(f.request(f.proof("POST", testURL, testToken, "made-up")))
	wantError(t, err, "use_dpop_nonce", "nonce", "")

	nonce := f.v.Nonce()
	res, err := f.v.Verify(f.request(f.proof("POST", testURL, testToken, nonce)))
	if err != nil || res.NonceStale {
		t.Fatalf("fresh nonce: res=%+v err=%v", res, err)
	}

	// Another instance holding the key accepts it too; one without does not.
	peer := New(Config{NonceKeys: []string{keyB, keyA}, NonceTTL: time.Minute, Now: func() time.Time { return f.now }})
	if _, err := peer.Verify(f.request(f.proof("POST", testURL, testToken, nonce))); err != nil {
		t.Fatalf("peer with the old key in its ring refused the nonce: %v", err)
	}
	stranger := New(Config{NonceKeys: []string{keyB}, NonceTTL: time.Minute, Now: func() time.Time { return f.now }})
	_, err = stranger.Verify(f.request(f.proof("POST", testURL, testToken, nonce)))
	wantError(t, err, "use_dpop_nonce", "nonce", "")

	// Past half its lifetime the nonce still works but a new one is due.
	f.now = f.now.Add(40 * time.Second)
	res, err = f.v.Verify(f.request(f.proof("POST", testURL, testToken, nonce)))
	if err != nil || !res.NonceStale {
		t.Fatalf("ageing nonce: res=%+v err=%v", res, err)
	}
	// Past its lifetime it is refused.
	f.now = f.now.Add(30 * time.Second)
	_, err = f.v.Verify(f.request(f.proof("POST", testURL, testToken, nonce)))
	wantError(t, err, "use_dpop_nonce", "nonce", "")
}

func TestReplayCacheExpiresAndFailsClosed(t *testing.T) {
	c := newReplayCache(2)
	now := time.Unix(1000, 0)
	if c.add("a", now, now.Add(10*time.Second)) != replayNew || c.add("a", now, now.Add(10*time.Second)) != replaySeen {
		t.Fatal("a second sighting must be a replay")
	}
	if c.add("b", now, now.Add(20*time.Second)) != replayNew {
		t.Fatal("b is new")
	}
	// Full: a new key is refused rather than an old one forgotten.
	if c.add("c", now, now.Add(20*time.Second)) != replayFull {
		t.Fatal("a full cache must refuse")
	}
	// Once "a" expired there is room again, and "a" itself is new again
	// (its proof is too old to pass the iat check by then).
	now = now.Add(11 * time.Second)
	if c.add("c", now, now.Add(20*time.Second)) != replayNew {
		t.Fatal("room after expiry")
	}
	if c.add("b", now, now.Add(20*time.Second)) != replaySeen {
		t.Fatal("b is still remembered")
	}
	// A clock far ahead empties everything without walking each second.
	now = now.Add(24 * time.Hour)
	if c.add("b", now, now.Add(time.Second)) != replayNew || len(c.seen) != 1 || len(c.buckets) != 1 {
		t.Fatalf("after a long gap: seen=%d buckets=%d", len(c.seen), len(c.buckets))
	}
}

// fakeShared is a replay store two verifiers ("instances") share.
type fakeShared struct {
	seen map[string]bool
	err  error
}

func (f *fakeShared) SeenProof(_ context.Context, key string, _ time.Time) (bool, error) {
	if f.err != nil {
		return false, f.err
	}
	was := f.seen[key]
	f.seen[key] = true
	return was, nil
}

// With a shared store a proof accepted by one instance is refused by the
// other; a store that fails closes the door (503 material, not a verdict).
func TestSharedReplayStore(t *testing.T) {
	shared := &fakeShared{seen: map[string]bool{}}
	a := newFixture(t, Config{Shared: shared})
	b := New(Config{Shared: shared, Now: func() time.Time { return a.now }})

	proof := a.proof("POST", testURL, testToken, "")
	if _, err := a.v.Verify(a.request(proof)); err != nil {
		t.Fatalf("instance a: %v", err)
	}
	_, err := b.Verify(a.request(proof))
	wantError(t, err, "invalid_dpop_proof", "replay", "used before")
	// Without the shared store, b would have accepted it.
	alone := New(Config{Now: func() time.Time { return a.now }})
	if _, err := alone.Verify(a.request(proof)); err != nil {
		t.Fatalf("an instance without the store has no way to know: %v", err)
	}

	shared.err = errors.New("connection refused")
	_, err = a.v.Verify(a.request(a.proof("POST", testURL, testToken, "")))
	var de *Error
	if !errors.As(err, &de) || !de.Unavailable || de.Reason != "store" {
		t.Fatalf("a failing store must be reported as unavailable, got %v", err)
	}
	shared.err = nil

	// A full local cache no longer refuses: the store decides.
	small := New(Config{Shared: shared, ReplayCapacity: 1, Now: func() time.Time { return a.now }})
	for i := 0; i < 3; i++ {
		if _, err := small.Verify(a.request(a.proof("POST", testURL, testToken, ""))); err != nil {
			t.Fatalf("proof %d with a full local cache: %v", i, err)
		}
	}
}
