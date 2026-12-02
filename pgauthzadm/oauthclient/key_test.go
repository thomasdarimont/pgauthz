package oauthclient

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// RFC 7638 §3.1: the example RSA key and its thumbprint.
func TestThumbprintRFC7638Vector(t *testing.T) {
	jwk := map[string]string{
		"kty": "RSA",
		"n":   "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
		"e":   "AQAB",
		"alg": "RS256", "kid": "2011-04-29", // not part of the thumbprint
	}
	if got, want := Thumbprint(jwk), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"; got != want {
		t.Fatalf("thumbprint = %s, want %s", got, want)
	}
	if Thumbprint(map[string]string{"kty": "oct", "k": "x"}) != "" {
		t.Fatal("a symmetric key has no thumbprint here")
	}
}

// Every supported key type signs a compact JWS that verifies against its
// own public JWK, with the algorithm the key type fixes.
func TestSignVerifiesPerKeyType(t *testing.T) {
	ec256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)

	for _, tc := range []struct {
		priv any
		alg  string
	}{{ec256, "ES256"}, {ec384, "ES384"}, {rsaKey, "PS256"}, {ed, "EdDSA"}} {
		der, err := x509.MarshalPKCS8PrivateKey(tc.priv)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ParseKeyPEM(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		if err != nil {
			t.Fatalf("%s: %v", tc.alg, err)
		}
		if k.Alg() != tc.alg {
			t.Fatalf("alg = %s, want %s", k.Alg(), tc.alg)
		}
		jws, err := k.Proof("POST", "https://api.example/access/v1/evaluation?x=1#f", "tok", "n1", time.Unix(1700000000, 0))
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(jws, ".")
		if len(parts) != 3 {
			t.Fatalf("%s: not a compact JWS", tc.alg)
		}
		sig, _ := b64.DecodeString(parts[2])
		input := parts[0] + "." + parts[1]
		ok := false
		switch pub := k.priv.Public().(type) {
		case *ecdsa.PublicKey:
			half := len(sig) / 2
			ok = ecdsa.Verify(pub, k.digest(input), new(big.Int).SetBytes(sig[:half]), new(big.Int).SetBytes(sig[half:]))
		case *rsa.PublicKey:
			ok = rsa.VerifyPSS(pub, k.hash, k.digest(input), sig, nil) == nil
		case ed25519.PublicKey:
			ok = ed25519.Verify(pub, []byte(input), sig)
		}
		if !ok {
			t.Fatalf("%s: signature does not verify", tc.alg)
		}

		var header struct {
			Typ string            `json:"typ"`
			Alg string            `json:"alg"`
			JWK map[string]string `json:"jwk"`
		}
		raw, _ := b64.DecodeString(parts[0])
		_ = json.Unmarshal(raw, &header)
		if header.Typ != "dpop+jwt" || header.Alg != tc.alg || Thumbprint(header.JWK) != k.Thumbprint() {
			t.Fatalf("%s: header = %+v", tc.alg, header)
		}
		var claims map[string]any
		raw, _ = b64.DecodeString(parts[1])
		_ = json.Unmarshal(raw, &claims)
		sum := sha256.Sum256([]byte("tok"))
		if claims["htu"] != "https://api.example/access/v1/evaluation" || claims["htm"] != "POST" ||
			claims["ath"] != b64.EncodeToString(sum[:]) || claims["nonce"] != "n1" || claims["jti"] == "" {
			t.Fatalf("%s: claims = %v", tc.alg, claims)
		}
	}
}

func TestKeyRefusals(t *testing.T) {
	short, _ := rsa.GenerateKey(rand.Reader, 1024)
	if _, err := NewKey(short); err == nil {
		t.Fatal("a 1024-bit RSA key must be refused")
	}
	p224, _ := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if _, err := NewKey(p224); err == nil {
		t.Fatal("P-224 must be refused")
	}
	if _, err := ParseKeyPEM([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")); err == nil {
		t.Fatal("a PEM without a private key must be refused")
	}
}
