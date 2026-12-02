package server

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Presenting a person's token to pgauthzd. The console acts AS THE PERSON
// on a few paths (the admin API, the Test tab's "as me" check): it sends
// the session's own access token. With DPOP_ENABLED that token is bound to
// a key of the session (RFC 9449), and a bound token is only accepted with
// a proof for exactly this request — which the console can make, because it
// is the client the token was issued to and holds the key.

// dpopNonces remembers the last DPoP-Nonce each pgauthzd host handed out.
var dpopNonces sync.Map // host -> nonce

// doAsSession sends req with the session's token: the DPoP scheme and a
// proof when the token is bound, Bearer otherwise. A pgauthzd that wants a
// (new) nonce answers 401 use_dpop_nonce and supplies it; the request is
// repeated once.
func (s *Server) doAsSession(hc *http.Client, se *session, req *http.Request) (*http.Response, error) {
	if hc == nil {
		hc = http.DefaultClient
	}
	if se.dpopKey == nil {
		req.Header.Set("Authorization", "Bearer "+se.accessToken)
		return hc.Do(req)
	}
	for attempt := 0; ; attempt++ {
		out := req.Clone(req.Context())
		if attempt > 0 && req.Body != nil {
			if req.GetBody == nil {
				return nil, errors.New("the request must be repeated with a DPoP nonce but its body cannot be read again")
			}
			body, err := req.GetBody()
			if err != nil {
				return nil, err
			}
			out.Body = body
		}
		nonce, _ := dpopNonces.Load(req.URL.Host)
		n, _ := nonce.(string)
		proof, err := se.dpopKey.Proof(req.Method, req.URL.String(), se.accessToken, n, time.Now())
		if err != nil {
			return nil, err
		}
		out.Header.Set("Authorization", "DPoP "+se.accessToken)
		out.Header.Set("DPoP", proof)
		resp, err := hc.Do(out)
		if err != nil {
			return nil, err
		}
		fresh := resp.Header.Get("DPoP-Nonce")
		if fresh != "" {
			dpopNonces.Store(req.URL.Host, fresh)
		}
		if resp.StatusCode == http.StatusUnauthorized && attempt == 0 && fresh != "" && wantsNonce(resp) {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
			resp.Body.Close()
			continue
		}
		return resp, nil
	}
}

// dpopRefusal handles a 401 from pgauthzd that is about DPoP. pgauthzd's
// body says only "invalid or missing authorization token"; the reason is in
// the challenge. It describes the deployment's security configuration, so
// it goes to the server log (with pgauthzd's request id), and into the
// person's error box only with ERROR_DETAILS_ENABLED. Returns the text to
// append to the message shown; "" for nothing.
func (s *Server) dpopRefusal(resp *http.Response) string {
	if resp.StatusCode != http.StatusUnauthorized {
		return ""
	}
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		if !strings.HasPrefix(v, "DPoP ") {
			continue
		}
		_, desc, found := strings.Cut(v, `error_description="`)
		if !found {
			continue
		}
		desc, _, _ = strings.Cut(desc, `"`)
		if !s.cfg.DPoPEnabled {
			desc += " — pgauthzd requires sender-constrained tokens (DPOP=required); set DPOP_ENABLED=true on the console and sign in again"
		} else {
			desc += " — sign in again if this session began before DPOP_ENABLED was set"
		}
		target := ""
		if resp.Request != nil {
			target = resp.Request.Method + " " + resp.Request.URL.Path
		}
		log.Printf("pgauthzd refused the session's token (DPoP) %s upstream_request_id=%s: %s", target, resp.Header.Get("X-Request-ID"), desc)
		if s.cfg.ErrorDetailsEnabled {
			return desc
		}
		return ""
	}
	return ""
}

func wantsNonce(resp *http.Response) bool {
	for _, v := range resp.Header.Values("WWW-Authenticate") {
		if strings.Contains(v, `error="use_dpop_nonce"`) {
			return true
		}
	}
	return false
}
