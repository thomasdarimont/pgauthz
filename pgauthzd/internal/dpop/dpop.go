// Package dpop verifies DPoP proofs (RFC 9449) on the resource-server side:
// the proof a client sends next to a sender-constrained access token to show
// that it holds the private key the token is bound to (`cnf.jkt`).
//
// What a proof must satisfy here (§4.3): one compact JWS of type dpop+jwt,
// signed with an allowed asymmetric algorithm by the public key it carries;
// `htm` and `htu` name this request; `iat` is recent; `ath` is the hash of
// the presented access token; the key's thumbprint is the token's `cnf.jkt`;
// the `jti` was not seen before; and, when nonces are on, `nonce` is one this
// deployment issued recently.
package dpop

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"thomasdarimont.de/authz/pgauthzadm/oauthclient"
)

// The modes of an instance or an issuer.
const (
	ModeOff      = "off"      // DPoP is not understood: the DPoP scheme is refused, cnf.jkt is ignored
	ModeOptional = "optional" // bearer tokens stay valid; a token bound to a key needs its proof
	ModeRequired = "required" // only DPoP-bound tokens with a valid proof
)

// ValidMode reports whether m is one of the three modes.
func ValidMode(m string) bool {
	return m == ModeOff || m == ModeOptional || m == ModeRequired
}

// SupportedAlgs are the proof algorithms the verifier can check. Symmetric
// algorithms and "none" are excluded by RFC 9449.
var SupportedAlgs = []string{"ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA", "RS256", "RS384", "RS512"}

// DefaultAlgs is the default allow-list: the FAPI 2.0 algorithms and their
// longer variants. RS256 and its siblings are supported but must be asked for.
var DefaultAlgs = []string{"ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}

// leeway is how far in the future a proof's iat may lie (clock skew).
const leeway = 10 * time.Second

// sharedTimeout bounds one query to the shared replay store.
const sharedTimeout = 2 * time.Second

// Error is a refused proof. Code is the RFC 9449 error for the
// WWW-Authenticate challenge; Reason is the metric label.
type Error struct {
	Code   string // invalid_dpop_proof | use_dpop_nonce | invalid_token
	Reason string // proof | replay | nonce | binding | store
	Detail string
	// Unavailable: the proof could not be checked (the shared replay store
	// did not answer). Not the client's fault: a 503, not a 401.
	Unavailable bool
}

// ReplayStore is a place shared by all instances that remembers used
// proofs (statestore.Store). SeenProof records key and reports whether it
// was recorded before.
type ReplayStore interface {
	SeenProof(ctx context.Context, key string, expires time.Time) (bool, error)
}

func (e *Error) Error() string { return e.Code + ": " + e.Detail }

func invalid(format string, args ...any) *Error {
	return &Error{Code: "invalid_dpop_proof", Reason: "proof", Detail: fmt.Sprintf(format, args...)}
}

// Config configures a Verifier.
type Config struct {
	// Algs is the allow-list of proof algorithms. Empty = DefaultAlgs.
	Algs []string
	// MaxAge is how old a proof's iat may be. Zero = 60 s.
	MaxAge time.Duration
	// NonceKeys, when set, turns server nonces on: the first key mints,
	// every key verifies (rotation). Instances sharing the keys accept each
	// other's nonces, with no shared state.
	NonceKeys []string
	// NonceTTL is how long a nonce is accepted. Zero = 5 min.
	NonceTTL time.Duration
	// ReplayCapacity bounds the jti cache. Zero = 500 000 entries.
	ReplayCapacity int
	// Shared, when set, is consulted after the instance's own cache, so a
	// proof used at another instance is refused here too. Nil = replay
	// protection per instance only.
	Shared ReplayStore
	// Now is the clock (tests). Nil = time.Now.
	Now func() time.Time
}

// Verifier checks proofs and remembers their jti values.
type Verifier struct {
	cfg    Config
	parser *jwt.Parser
	replay *replayCache
	nonces *nonceSource
}

// New builds a verifier.
func New(cfg Config) *Verifier {
	if len(cfg.Algs) == 0 {
		cfg.Algs = DefaultAlgs
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = time.Minute
	}
	if cfg.NonceTTL <= 0 {
		cfg.NonceTTL = 5 * time.Minute
	}
	if cfg.ReplayCapacity <= 0 {
		cfg.ReplayCapacity = 500_000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	v := &Verifier{
		cfg: cfg,
		// The proof has no exp; iat is checked below against MaxAge.
		parser: jwt.NewParser(jwt.WithValidMethods(cfg.Algs), jwt.WithoutClaimsValidation()),
		replay: newReplayCache(cfg.ReplayCapacity),
	}
	if len(cfg.NonceKeys) > 0 {
		v.nonces = &nonceSource{keys: cfg.NonceKeys, ttl: cfg.NonceTTL}
	}
	return v
}

// Algs is the allow-list, for the challenge's `algs` parameter.
func (v *Verifier) Algs() []string { return v.cfg.Algs }

// NoncesEnabled reports whether proofs must carry a server nonce.
func (v *Verifier) NoncesEnabled() bool { return v.nonces != nil }

// Nonce mints a nonce for the DPoP-Nonce response header ("" when nonces
// are off).
func (v *Verifier) Nonce() string {
	if v.nonces == nil {
		return ""
	}
	return v.nonces.mint(v.cfg.Now())
}

// Request is what a proof is checked against.
type Request struct {
	// Proof is the DPoP header's value.
	Proof  string
	Method string
	// URLs are the URLs this request may legitimately have been addressed
	// to (scheme, host, path; no query). The proof's htu must be one of them.
	URLs []string
	// AccessToken is the presented token; JKT its cnf.jkt.
	AccessToken string
	JKT         string
	// Context bounds the shared replay store's query. Nil = background.
	Context context.Context
}

// Result is a verified proof.
type Result struct {
	// JKT is the proof key's thumbprint (equal to the token's cnf.jkt).
	JKT string
	// NonceStale: the nonce was valid but past half its lifetime — the
	// response should carry a fresh one so the client rolls over smoothly.
	NonceStale bool
}

// Verify checks one proof. A nil error means the caller holds the key the
// access token is bound to and this proof was not used before.
func (v *Verifier) Verify(req Request) (*Result, error) {
	if req.JKT == "" {
		return nil, &Error{Code: "invalid_token", Reason: "binding", Detail: "the access token is not bound to a key (no cnf.jkt)"}
	}
	if req.Proof == "" {
		return nil, invalid("no DPoP proof")
	}
	// A proof is small: a header with one public key and six claims.
	if len(req.Proof) > 8192 {
		return nil, invalid("proof too large")
	}

	var thumbprint string
	claims := jwt.MapClaims{}
	_, err := v.parser.ParseWithClaims(req.Proof, claims, func(t *jwt.Token) (any, error) {
		if typ, _ := t.Header["typ"].(string); !strings.EqualFold(typ, "dpop+jwt") {
			return nil, errors.New(`typ is not "dpop+jwt"`)
		}
		raw, ok := t.Header["jwk"].(map[string]any)
		if !ok {
			return nil, errors.New("no jwk header")
		}
		key, tp, err := publicKey(raw)
		if err != nil {
			return nil, err
		}
		thumbprint = tp
		return key, nil
	})
	if err != nil {
		return nil, invalid("%v", err)
	}

	if htm, _ := claims["htm"].(string); htm != req.Method {
		return nil, invalid("htm %q is not the request method %s", htm, req.Method)
	}
	htu, _ := claims["htu"].(string)
	if !matchesURL(htu, req.URLs) {
		return nil, invalid("htu %q is not this request's URL", htu)
	}
	jti, _ := claims["jti"].(string)
	if jti == "" || len(jti) > 256 {
		return nil, invalid("jti is missing or too long")
	}
	iatF, ok := claims["iat"].(float64)
	if !ok {
		return nil, invalid("iat is missing")
	}
	now := v.cfg.Now()
	iat := time.Unix(int64(iatF), 0)
	if iat.After(now.Add(leeway)) {
		return nil, invalid("iat lies in the future")
	}
	if now.Sub(iat) > v.cfg.MaxAge {
		return nil, invalid("proof is older than %s", v.cfg.MaxAge)
	}
	sum := sha256.Sum256([]byte(req.AccessToken))
	ath, _ := claims["ath"].(string)
	if subtle.ConstantTimeCompare([]byte(ath), []byte(base64.RawURLEncoding.EncodeToString(sum[:]))) != 1 {
		return nil, invalid("ath is not the hash of the presented access token")
	}
	if subtle.ConstantTimeCompare([]byte(thumbprint), []byte(req.JKT)) != 1 {
		return nil, &Error{Code: "invalid_token", Reason: "binding", Detail: "the proof key is not the key the access token is bound to"}
	}

	res := &Result{JKT: thumbprint}
	if v.nonces != nil {
		nonce, _ := claims["nonce"].(string)
		age, ok := v.nonces.age(nonce, now)
		if !ok {
			return nil, &Error{Code: "use_dpop_nonce", Reason: "nonce", Detail: "the proof needs a current server nonce"}
		}
		res.NonceStale = age > v.cfg.NonceTTL/2
	}

	// Last, so that only a proof that is otherwise valid occupies a slot.
	// The entry lives as long as the proof could still pass the iat check.
	key, expires := thumbprint+"\x00"+jti, iat.Add(v.cfg.MaxAge+leeway)
	switch v.replay.add(key, now, expires) {
	case replaySeen:
		return nil, &Error{Code: "invalid_dpop_proof", Reason: "replay", Detail: "the proof was used before (jti)"}
	case replayFull:
		// Without a shared store the cache is the only memory: fail closed.
		// With one, the store decides and the cache is only the fast path.
		if v.cfg.Shared == nil {
			return nil, &Error{Code: "invalid_dpop_proof", Reason: "replay", Detail: "the replay cache is full; retry shortly"}
		}
	}
	if v.cfg.Shared != nil {
		ctx := req.Context
		if ctx == nil {
			ctx = context.Background()
		}
		ctx, cancel := context.WithTimeout(ctx, sharedTimeout)
		defer cancel()
		seen, err := v.cfg.Shared.SeenProof(ctx, key, expires)
		if err != nil {
			// Fail closed: accepting unchecked proofs while the store is
			// down would silently drop the cross-instance protection.
			return nil, &Error{Code: "server_error", Reason: "store", Detail: "the DPoP replay store is unavailable", Unavailable: true}
		}
		if seen {
			return nil, &Error{Code: "invalid_dpop_proof", Reason: "replay", Detail: "the proof was used before (jti)"}
		}
	}
	return res, nil
}

// publicKey turns the proof's jwk header into a verification key and its
// RFC 7638 thumbprint. A private or symmetric key is refused (§4.3 item 7).
func publicKey(raw map[string]any) (crypto.PublicKey, string, error) {
	for _, private := range []string{"d", "p", "q", "dp", "dq", "qi", "k", "oth"} {
		if _, has := raw[private]; has {
			return nil, "", errors.New("the jwk header contains private key material")
		}
	}
	jwk := map[string]string{}
	for _, m := range []string{"kty", "crv", "x", "y", "n", "e"} {
		if s, ok := raw[m].(string); ok {
			jwk[m] = s
		}
	}
	dec := func(member string) ([]byte, error) {
		b, err := base64.RawURLEncoding.DecodeString(jwk[member])
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("jwk member %q is missing or not base64url", member)
		}
		return b, nil
	}
	var key crypto.PublicKey
	switch jwk["kty"] {
	case "EC":
		var curve elliptic.Curve
		switch jwk["crv"] {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, "", fmt.Errorf("unsupported curve %q", jwk["crv"])
		}
		x, err := dec("x")
		if err != nil {
			return nil, "", err
		}
		y, err := dec("y")
		if err != nil {
			return nil, "", err
		}
		size := (curve.Params().BitSize + 7) / 8
		if len(x) > size || len(y) > size {
			return nil, "", errors.New("jwk coordinate longer than the curve's field")
		}
		point := make([]byte, 1+2*size)
		point[0] = 0x04
		copy(point[1+size-len(x):], x)
		copy(point[1+2*size-len(y):], y)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, point)
		if err != nil {
			return nil, "", fmt.Errorf("jwk is not a point on %s", jwk["crv"])
		}
		key = pub
	case "RSA":
		n, err := dec("n")
		if err != nil {
			return nil, "", err
		}
		e, err := dec("e")
		if err != nil {
			return nil, "", err
		}
		modulus := new(big.Int).SetBytes(n)
		if modulus.BitLen() < 2048 {
			return nil, "", fmt.Errorf("RSA key of %d bits is too short", modulus.BitLen())
		}
		exp := new(big.Int).SetBytes(e)
		if !exp.IsInt64() || exp.Int64() < 3 || exp.Int64() > 1<<31-1 {
			return nil, "", errors.New("unsupported RSA exponent")
		}
		key = &rsa.PublicKey{N: modulus, E: int(exp.Int64())}
	case "OKP":
		if jwk["crv"] != "Ed25519" {
			return nil, "", fmt.Errorf("unsupported curve %q", jwk["crv"])
		}
		x, err := dec("x")
		if err != nil {
			return nil, "", err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, "", errors.New("jwk is not an Ed25519 public key")
		}
		key = ed25519.PublicKey(x)
	default:
		return nil, "", fmt.Errorf("unsupported key type %q", jwk["kty"])
	}
	tp := oauthclient.Thumbprint(jwk)
	if tp == "" {
		return nil, "", errors.New("jwk has no thumbprint")
	}
	return key, tp, nil
}

// matchesURL compares htu with the candidate URLs after the normalisation
// RFC 9449 §4.3 asks for: scheme and host case-insensitively, default ports
// dropped, query and fragment ignored.
func matchesURL(htu string, candidates []string) bool {
	got, ok := normalizeURL(htu)
	if !ok {
		return false
	}
	for _, c := range candidates {
		if want, ok := normalizeURL(c); ok && want == got {
			return true
		}
	}
	return false
}

func normalizeURL(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Host)
	if (scheme == "https" && strings.HasSuffix(host, ":443")) || (scheme == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return scheme + "://" + host + path, true
}
