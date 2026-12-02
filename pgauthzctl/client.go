package main

// The two transports of pgauthzctl. The long-run one is pgauthzd's admin
// API (ADR 0016): --server with a bearer token of the admin identity
// provider (people) or a client certificate the admin listener's mTLS maps
// (machines: CI, Terraform runners) — the actor in the audit trail is then
// whoever authenticated, not a flag. The direct database connection (--dsn)
// remains for installation-time work, `model test`, break-glass and the
// verbs that have no admin endpoint yet; it is on its way out for routine
// operations.
//
// A machine without a client certificate obtains its own token instead of
// being handed one: --token-url with --client-id and --signing-key is the
// client credentials grant with private_key_jwt, and --dpop asks for a
// token bound to a key made for this run and proves it on every request
// (RFC 9449) — what a FAPI 2.0 deployment of pgauthzd (DPOP=required) wants.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"thomasdarimont.de/authz/pgauthzadm/oauthclient"
)

// serverFlags are the admin-API connection flags, registered next to --dsn.
type serverFlags struct {
	server, token, cert, key, ca *string

	tokenURL, clientID, signingKey, signingKeyID, scope, resource, assertionAudience *string
	dpop                                                                             *bool
}

func newServerFlags(fs *flag.FlagSet) serverFlags {
	return serverFlags{
		server: fs.String("server", os.Getenv("PGAUTHZ_SERVER"), "pgauthzd admin API base URL, e.g. https://pgauthz-admin.example:8082 (or PGAUTHZ_SERVER); the long-run transport"),
		token:  fs.String("token", os.Getenv("PGAUTHZ_TOKEN"), "bearer token of the admin identity provider (or PGAUTHZ_TOKEN)"),
		cert:   fs.String("cert", os.Getenv("PGAUTHZ_CLIENT_CERT"), "client certificate (PEM) for the admin listener's mTLS (or PGAUTHZ_CLIENT_CERT)"),
		key:    fs.String("key", os.Getenv("PGAUTHZ_CLIENT_KEY"), "the certificate's private key (PEM) (or PGAUTHZ_CLIENT_KEY)"),
		ca:     fs.String("ca", os.Getenv("PGAUTHZ_CA"), "CA bundle (PEM) that signs the admin listener's certificate (or PGAUTHZ_CA); default: the system roots"),

		tokenURL:          fs.String("token-url", os.Getenv("PGAUTHZ_TOKEN_URL"), "token endpoint of the admin identity provider: obtain the token with the client credentials grant and private_key_jwt instead of passing --token (or PGAUTHZ_TOKEN_URL)"),
		clientID:          fs.String("client-id", os.Getenv("PGAUTHZ_CLIENT_ID"), "client id for --token-url (or PGAUTHZ_CLIENT_ID)"),
		signingKey:        fs.String("signing-key", os.Getenv("PGAUTHZ_SIGNING_KEY"), "the client's private key (PEM; EC, RSA or Ed25519) that signs the client assertion (or PGAUTHZ_SIGNING_KEY)"),
		signingKeyID:      fs.String("signing-key-id", os.Getenv("PGAUTHZ_SIGNING_KEY_ID"), "the key's id (kid) in the client's registered key set (or PGAUTHZ_SIGNING_KEY_ID)"),
		scope:             fs.String("scope", os.Getenv("PGAUTHZ_SCOPE"), "scope to request with --token-url (or PGAUTHZ_SCOPE)"),
		resource:          fs.String("resource", os.Getenv("PGAUTHZ_RESOURCE"), "resource indicator (RFC 8707) to request with --token-url: the API's audience (or PGAUTHZ_RESOURCE)"),
		assertionAudience: fs.String("assertion-audience", os.Getenv("PGAUTHZ_ASSERTION_AUDIENCE"), "audience of the client assertion; default: the token URL — FAPI 2.0 servers expect their issuer identifier (or PGAUTHZ_ASSERTION_AUDIENCE)"),
		dpop:              fs.Bool("dpop", os.Getenv("PGAUTHZ_DPOP") == "true", "with --token-url: request a DPoP-bound token and send a proof with every request (or PGAUTHZ_DPOP=true)"),
	}
}

func (f serverFlags) set() bool { return *f.server != "" }

// adminClient talks to pgauthzd's admin API.
type adminClient struct {
	base string
	hc   *http.Client
	tok  string
}

func newAdminClient(f serverFlags) (*adminClient, error) {
	base := strings.TrimRight(*f.server, "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return nil, fmt.Errorf("--server must be an http(s) URL, got %q", base)
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if *f.ca != "" {
		pem, err := os.ReadFile(*f.ca)
		if err != nil {
			return nil, fmt.Errorf("reading --ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("--ca %q contains no certificates", *f.ca)
		}
		tlsCfg.RootCAs = pool
	}
	if (*f.cert == "") != (*f.key == "") {
		return nil, fmt.Errorf("--cert and --key go together")
	}
	if *f.cert != "" {
		c, err := tls.LoadX509KeyPair(*f.cert, *f.key)
		if err != nil {
			return nil, fmt.Errorf("loading the client certificate: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{c}
	}
	var transport http.RoundTripper = &http.Transport{TLSClientConfig: tlsCfg}
	switch {
	case *f.tokenURL != "":
		if *f.token != "" {
			return nil, fmt.Errorf("--token and --token-url are two ways to the same credential; use one")
		}
		src, err := newTokenSource(f)
		if err != nil {
			return nil, err
		}
		transport = &oauthclient.Transport{Source: src, Base: transport}
	case *f.dpop:
		return nil, fmt.Errorf("--dpop needs --token-url: a DPoP-bound token belongs to the key that requested it, so pgauthzctl has to request it itself")
	case *f.token == "" && *f.cert == "":
		return nil, fmt.Errorf("the admin API needs a credential: --token (or PGAUTHZ_TOKEN), --token-url with --client-id and --signing-key, or --cert/--key (or PGAUTHZ_CLIENT_CERT/_KEY) against an mTLS admin listener")
	}
	return &adminClient{base: base, tok: *f.token, hc: &http.Client{Timeout: 60 * time.Second, Transport: transport}}, nil
}

// newTokenSource is the client credentials grant with private_key_jwt, and
// with --dpop a key of this run that the token is bound to.
func newTokenSource(f serverFlags) (*oauthclient.TokenSource, error) {
	if *f.clientID == "" || *f.signingKey == "" {
		return nil, fmt.Errorf("--token-url needs --client-id and --signing-key (private_key_jwt)")
	}
	if !strings.HasPrefix(*f.tokenURL, "https://") && !strings.HasPrefix(*f.tokenURL, "http://") {
		return nil, fmt.Errorf("--token-url must be an http(s) URL, got %q", *f.tokenURL)
	}
	key, err := oauthclient.LoadKeyFile(*f.signingKey)
	if err != nil {
		return nil, fmt.Errorf("reading --signing-key: %w", err)
	}
	key.KeyID = *f.signingKeyID
	cfg := oauthclient.Config{
		TokenURL: *f.tokenURL, ClientID: *f.clientID, ClientKey: key,
		AssertionAudience: *f.assertionAudience, Scope: *f.scope, Resource: *f.resource,
	}
	if *f.dpop {
		if cfg.DPoPKey, err = oauthclient.GenerateKey(); err != nil {
			return nil, err
		}
	}
	// The identity provider is usually signed by a public CA; --ca (the
	// admin listener's) is trusted in addition, for private deployments.
	if *f.ca != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if pem, err := os.ReadFile(*f.ca); err == nil {
			pool.AppendCertsFromPEM(pem)
		}
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}}}
	}
	return oauthclient.NewTokenSource(cfg)
}

// apiError is pgauthzd's {status, message}.
type apiError struct {
	Status  int    `json:"status"`
	Message string `json:"message"`
}

func (e *apiError) Error() string {
	return fmt.Sprintf("pgauthzd answered %d: %s", e.Status, e.Message)
}

// do sends a request; out receives the JSON answer (nil to ignore it); a
// non-2xx answer is an *apiError.
func (c *adminClient) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.tok != "" {
		req.Header.Set("Authorization", "Bearer "+c.tok)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		e := &apiError{Status: resp.StatusCode}
		if json.Unmarshal(raw, e) != nil || e.Message == "" {
			e.Message = strings.TrimSpace(string(raw))
		}
		return e
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// doStream is do for a non-JSON answer (the CSV takeout): the body is
// copied to w as it arrives; a non-2xx answer is the API's error.
func (c *adminClient) doStream(ctx context.Context, method, path string, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, nil)
	if err != nil {
		return err
	}
	if c.tok != "" {
		req.Header.Set("Authorization", "Bearer "+c.tok)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		e := &apiError{Status: resp.StatusCode}
		if json.Unmarshal(raw, e) != nil || e.Message == "" {
			e.Message = strings.TrimSpace(string(raw))
		}
		return e
	}
	_, err = io.Copy(w, resp.Body)
	return err
}
