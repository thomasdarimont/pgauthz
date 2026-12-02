// Package oauthclient is the client half of a FAPI 2.0 style deployment:
// private_key_jwt client authentication (RFC 7523, OpenID Connect Core §9)
// and DPoP sender-constrained access tokens (RFC 9449). It is what a
// machine caller of pgauthzd needs — pgauthzctl today, a synchronising
// follower or an event receiver later — and it lives in pgauthzadm because
// that is the module every Go component already shares.
//
// Standard library only: a compact JWS is two base64url segments and a
// signature, and the algorithms are fixed by the key type (ES256/384/512 for
// the NIST curves, PS256 for RSA, EdDSA for Ed25519 — the FAPI 2.0 set).
package oauthclient

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
)

// Key is a private signing key with the JWS algorithm its type fixes.
type Key struct {
	priv crypto.Signer
	alg  string
	hash crypto.Hash
	// KeyID is the `kid` header of client assertions (the key's id in the
	// client's registered key set). DPoP proofs carry the public key itself.
	KeyID string
}

var b64 = base64.RawURLEncoding

// GenerateKey creates a fresh P-256 key: the usual DPoP key of a short-lived
// process, never written anywhere.
func GenerateKey() (*Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return NewKey(priv)
}

// NewKey wraps an ECDSA (P-256/384/521), RSA (at least 2048 bits) or Ed25519
// private key.
func NewKey(priv crypto.Signer) (*Key, error) {
	switch k := priv.(type) {
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return &Key{priv: k, alg: "ES256", hash: crypto.SHA256}, nil
		case elliptic.P384():
			return &Key{priv: k, alg: "ES384", hash: crypto.SHA384}, nil
		case elliptic.P521():
			return &Key{priv: k, alg: "ES512", hash: crypto.SHA512}, nil
		}
		return nil, errors.New("unsupported elliptic curve (P-256, P-384 and P-521 are)")
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return nil, fmt.Errorf("RSA key of %d bits is too short (2048 at least)", k.N.BitLen())
		}
		return &Key{priv: k, alg: "PS256", hash: crypto.SHA256}, nil
	case ed25519.PrivateKey:
		return &Key{priv: k, alg: "EdDSA"}, nil
	}
	return nil, fmt.Errorf("unsupported private key type %T", priv)
}

// LoadKeyFile reads a PEM private key (PKCS #8, SEC 1 "EC PRIVATE KEY" or
// PKCS #1 "RSA PRIVATE KEY").
func LoadKeyFile(path string) (*Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParseKeyPEM(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// ParseKeyPEM parses the first private key of a PEM document.
func ParseKeyPEM(raw []byte) (*Key, error) {
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			return nil, errors.New("no PEM private key found")
		}
		switch block.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			signer, ok := k.(crypto.Signer)
			if !ok {
				return nil, fmt.Errorf("unsupported private key type %T", k)
			}
			return NewKey(signer)
		case "EC PRIVATE KEY":
			k, err := x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			return NewKey(k)
		case "RSA PRIVATE KEY":
			k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			return NewKey(k)
		}
	}
}

// MarshalPEM encodes the private key as a PKCS #8 PEM document, for a
// caller that keeps a DPoP key next to the token bound to it (a session).
// ParseKeyPEM reads it back.
func (k *Key) MarshalPEM() ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k.priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// Alg is the JWS algorithm the key signs with.
func (k *Key) Alg() string { return k.alg }

// PublicJWK is the public key as a JWK (RFC 7517), required members only.
func (k *Key) PublicJWK() map[string]string {
	switch pub := k.priv.Public().(type) {
	case *ecdsa.PublicKey:
		point, err := pub.Bytes() // 0x04 || X || Y, fixed width
		if err != nil {
			return nil
		}
		size := (len(point) - 1) / 2
		return map[string]string{"kty": "EC", "crv": pub.Curve.Params().Name,
			"x": b64.EncodeToString(point[1 : 1+size]), "y": b64.EncodeToString(point[1+size:])}
	case *rsa.PublicKey:
		return map[string]string{"kty": "RSA", "n": b64.EncodeToString(pub.N.Bytes()),
			"e": b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes())}
	case ed25519.PublicKey:
		return map[string]string{"kty": "OKP", "crv": "Ed25519", "x": b64.EncodeToString(pub)}
	}
	return nil
}

// Thumbprint is the key's RFC 7638 SHA-256 thumbprint: what an authorization
// server writes into a DPoP-bound token's `cnf.jkt`.
func (k *Key) Thumbprint() string {
	return Thumbprint(k.PublicJWK())
}

// Thumbprint computes the RFC 7638 SHA-256 thumbprint of a public JWK given
// as its string members; "" when the key type is not one of EC, RSA, OKP or
// a required member is missing.
func Thumbprint(jwk map[string]string) string {
	var members []string
	switch jwk["kty"] {
	case "EC":
		members = []string{"crv", "kty", "x", "y"}
	case "RSA":
		members = []string{"e", "kty", "n"}
	case "OKP":
		members = []string{"crv", "kty", "x"}
	default:
		return ""
	}
	// The required members in lexicographic order, no whitespace (§3.2).
	buf := []byte{'{'}
	for i, m := range members {
		if jwk[m] == "" {
			return ""
		}
		if i > 0 {
			buf = append(buf, ',')
		}
		name, _ := json.Marshal(m)
		val, _ := json.Marshal(jwk[m])
		buf = append(append(append(buf, name...), ':'), val...)
	}
	buf = append(buf, '}')
	sum := sha256.Sum256(buf)
	return b64.EncodeToString(sum[:])
}

// sign builds the compact JWS of header and claims.
func (k *Key) sign(header, claims map[string]any) (string, error) {
	header["alg"] = k.alg
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(c)

	var sig []byte
	switch priv := k.priv.(type) {
	case *ecdsa.PrivateKey:
		// JWS wants R || S at the curve's width, not ASN.1 (RFC 7518 §3.4).
		r, s, err := ecdsa.Sign(rand.Reader, priv, k.digest(input))
		if err != nil {
			return "", err
		}
		size := (priv.Curve.Params().BitSize + 7) / 8
		sig = make([]byte, 2*size)
		r.FillBytes(sig[:size])
		s.FillBytes(sig[size:])
	case *rsa.PrivateKey:
		sig, err = rsa.SignPSS(rand.Reader, priv, k.hash, k.digest(input), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			return "", err
		}
	case ed25519.PrivateKey:
		sig = ed25519.Sign(priv, []byte(input))
	}
	return input + "." + b64.EncodeToString(sig), nil
}

func (k *Key) digest(input string) []byte {
	switch k.hash {
	case crypto.SHA384:
		d := sha512.Sum384([]byte(input))
		return d[:]
	case crypto.SHA512:
		d := sha512.Sum512([]byte(input))
		return d[:]
	}
	d := sha256.Sum256([]byte(input))
	return d[:]
}

// randomID is a 128-bit random identifier (a `jti`).
func randomID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return b64.EncodeToString(b[:])
}
