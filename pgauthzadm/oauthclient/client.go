package oauthclient

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ClientAssertion builds a private_key_jwt client assertion (RFC 7523 §3):
// issuer and subject are the client id, the audience names the authorization
// server, and the assertion lives for a minute.
func (k *Key) ClientAssertion(clientID, audience string, now time.Time) (string, error) {
	header := map[string]any{"typ": "JWT"}
	if k.KeyID != "" {
		header["kid"] = k.KeyID
	}
	return k.sign(header, map[string]any{
		"iss": clientID, "sub": clientID, "aud": audience,
		"jti": randomID(), "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Minute).Unix(),
	})
}

// Proof builds a DPoP proof (RFC 9449 §4.2) for one request. accessToken is
// empty at the token endpoint and the presented token everywhere else (its
// hash becomes `ath`); nonce is the server's last DPoP-Nonce, if any. The
// URL's query and fragment are not part of `htu`.
func (k *Key) Proof(method, rawURL, accessToken, nonce string, now time.Time) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	u.RawQuery, u.Fragment = "", ""
	claims := map[string]any{"jti": randomID(), "htm": method, "htu": u.String(), "iat": now.Unix()}
	if accessToken != "" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["ath"] = b64.EncodeToString(sum[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	return k.sign(map[string]any{"typ": "dpop+jwt", "jwk": k.PublicJWK()}, claims)
}

// Config describes a confidential client that obtains access tokens with the
// client credentials grant.
type Config struct {
	// TokenURL is the authorization server's token endpoint.
	TokenURL string
	ClientID string
	// ClientKey signs the client assertion (private_key_jwt).
	ClientKey *Key
	// AssertionAudience is the assertion's `aud`. Authorization servers
	// differ: the issuer identifier (FAPI 2.0) or the token endpoint.
	// Empty = TokenURL.
	AssertionAudience string
	// DPoPKey, when set, requests DPoP-bound tokens and signs the proofs.
	// Nil = bearer tokens.
	DPoPKey *Key
	Scope   string
	// Resource is the RFC 8707 resource indicator (the API's identifier),
	// for authorization servers that take the audience from it.
	Resource string
	// HTTPClient reaches the token endpoint. Nil = a client with a 30 s timeout.
	HTTPClient *http.Client
	// Now is the clock (tests). Nil = time.Now.
	Now func() time.Time
}

// Token is an access token and how to present it.
type Token struct {
	AccessToken string
	// Type is "DPoP" or "Bearer", as the authorization server answered.
	Type   string
	Expiry time.Time
}

// TokenSource obtains and caches access tokens.
type TokenSource struct {
	cfg Config

	mu    sync.Mutex
	tok   *Token
	nonce string // the token endpoint's last DPoP-Nonce
}

// NewTokenSource validates the configuration.
func NewTokenSource(cfg Config) (*TokenSource, error) {
	switch {
	case cfg.TokenURL == "":
		return nil, errors.New("oauthclient: a token URL is required")
	case cfg.ClientID == "":
		return nil, errors.New("oauthclient: a client id is required")
	case cfg.ClientKey == nil:
		return nil, errors.New("oauthclient: a client key is required (private_key_jwt)")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.AssertionAudience == "" {
		cfg.AssertionAudience = cfg.TokenURL
	}
	return &TokenSource{cfg: cfg}, nil
}

// Token returns a token valid for at least another 30 seconds.
func (s *TokenSource) Token(ctx context.Context) (*Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tok != nil && s.cfg.Now().Add(30*time.Second).Before(s.tok.Expiry) {
		return s.tok, nil
	}
	tok, err := s.fetch(ctx)
	if err != nil {
		return nil, err
	}
	s.tok = tok
	return tok, nil
}

// Invalidate drops the cached token (the resource server refused it).
func (s *TokenSource) Invalidate() {
	s.mu.Lock()
	s.tok = nil
	s.mu.Unlock()
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Error       string `json:"error"`
	Description string `json:"error_description"`
}

func (s *TokenSource) fetch(ctx context.Context) (*Token, error) {
	// The authorization server may demand a nonce in the proof: it answers
	// 400 use_dpop_nonce with a DPoP-Nonce header, and the request is sent
	// once more (RFC 9449 §8).
	for attempt := 0; ; attempt++ {
		now := s.cfg.Now()
		assertion, err := s.cfg.ClientKey.ClientAssertion(s.cfg.ClientID, s.cfg.AssertionAudience, now)
		if err != nil {
			return nil, err
		}
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_id":             {s.cfg.ClientID},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
		}
		if s.cfg.Scope != "" {
			form.Set("scope", s.cfg.Scope)
		}
		if s.cfg.Resource != "" {
			form.Set("resource", s.cfg.Resource)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.TokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		if s.cfg.DPoPKey != nil {
			proof, err := s.cfg.DPoPKey.Proof(http.MethodPost, s.cfg.TokenURL, "", s.nonce, now)
			if err != nil {
				return nil, err
			}
			req.Header.Set("DPoP", proof)
		}
		resp, err := s.cfg.HTTPClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("token endpoint: %w", err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if n := resp.Header.Get("DPoP-Nonce"); n != "" {
			s.nonce = n
		}
		var tr tokenResponse
		_ = json.Unmarshal(raw, &tr)
		if resp.StatusCode/100 != 2 {
			if tr.Error == "use_dpop_nonce" && attempt == 0 && s.cfg.DPoPKey != nil && s.nonce != "" {
				continue
			}
			if tr.Error != "" {
				return nil, fmt.Errorf("token endpoint answered %d: %s: %s", resp.StatusCode, tr.Error, tr.Description)
			}
			return nil, fmt.Errorf("token endpoint answered %d", resp.StatusCode)
		}
		if tr.AccessToken == "" {
			return nil, errors.New("token endpoint answered without an access_token")
		}
		typ := "Bearer"
		if strings.EqualFold(tr.TokenType, "DPoP") {
			typ = "DPoP"
		}
		// Asking for a bound token and receiving a bearer one would silently
		// drop the sender constraint; refuse it.
		if s.cfg.DPoPKey != nil && typ != "DPoP" {
			return nil, fmt.Errorf("the authorization server issued a %q token although a DPoP proof was sent; is DPoP enabled for client %q?", tr.TokenType, s.cfg.ClientID)
		}
		ttl := time.Duration(tr.ExpiresIn) * time.Second
		if ttl <= 0 {
			ttl = time.Minute
		}
		return &Token{AccessToken: tr.AccessToken, Type: typ, Expiry: now.Add(ttl)}, nil
	}
}

// Transport authorizes each request with a token of the source: the
// Authorization header, and for a DPoP-bound token the proof for exactly
// this method and URL.
type Transport struct {
	Source *TokenSource
	// Base performs the request. Nil = http.DefaultTransport.
	Base http.RoundTripper

	mu     sync.Mutex
	nonces map[string]string // resource server host -> last DPoP-Nonce
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.Base
	if base == nil {
		base = http.DefaultTransport
	}
	for attempt := 0; ; attempt++ {
		tok, err := t.Source.Token(req.Context())
		if err != nil {
			return nil, err
		}
		out := req.Clone(req.Context())
		if attempt > 0 && req.Body != nil {
			if req.GetBody == nil {
				return nil, errors.New("oauthclient: the request must be repeated with a DPoP nonce but its body cannot be read again")
			}
			if out.Body, err = req.GetBody(); err != nil {
				return nil, err
			}
		}
		out.Header.Set("Authorization", tok.Type+" "+tok.AccessToken)
		if tok.Type == "DPoP" {
			proof, err := t.Source.cfg.DPoPKey.Proof(req.Method, req.URL.String(), tok.AccessToken, t.nonce(req.URL.Host), t.Source.cfg.Now())
			if err != nil {
				return nil, err
			}
			out.Header.Set("DPoP", proof)
		}
		resp, err := base.RoundTrip(out)
		if err != nil {
			return nil, err
		}
		if n := resp.Header.Get("DPoP-Nonce"); n != "" {
			t.setNonce(req.URL.Host, n)
		}
		// A resource server that wants a (new) nonce answers 401
		// use_dpop_nonce and supplies it; repeat once (RFC 9449 §9).
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && tok.Type == "DPoP" &&
			resp.Header.Get("DPoP-Nonce") != "" && challengeHas(resp, "use_dpop_nonce") {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			continue
		}
		return resp, nil
	}
}

func challengeHas(resp *http.Response, code string) bool {
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		if strings.Contains(v, `error="`+code+`"`) {
			return true
		}
	}
	return false
}

func (t *Transport) nonce(host string) string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.nonces[host]
}

func (t *Transport) setNonce(host, nonce string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.nonces == nil {
		t.nonces = map[string]string{}
	}
	t.nonces[host] = nonce
}
