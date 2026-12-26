package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"
)

type jwk struct{ Kty, Kid, Use, Alg, N, E, Crv, X, Y string }

// public returns the key if it is strong enough and fits the algorithm.
func (k jwk) public(alg string) crypto.PublicKey {
	dec := func(s string) []byte { b, _ := base64.RawURLEncoding.DecodeString(s); return b }
	if k.Use == "enc" || k.Alg != "" && k.Alg != alg {
		return nil
	}
	switch {
	case k.Kty == "RSA" && (alg == "RS256" || alg == "PS256"):
		n, e := new(big.Int).SetBytes(dec(k.N)), new(big.Int).SetBytes(dec(k.E))
		if n.BitLen() < 2048 || n.BitLen() > 8192 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 {
			return nil
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}
	case k.Kty == "EC" && alg == "ES256" && k.Crv == "P-256":
		x, y := dec(k.X), dec(k.Y)
		if len(x) != 32 || len(y) != 32 {
			return nil
		}
		p, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), slices.Concat([]byte{4}, x, y))
		if err != nil {
			return nil
		}
		return p
	}
	return nil
}

func verifySignature(alg string, key crypto.PublicKey, digest, sig []byte) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		if alg == "PS256" {
			return rsa.VerifyPSS(k, crypto.SHA256, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest, sig) == nil
	case *ecdsa.PublicKey:
		return len(sig) == 64 && ecdsa.Verify(k, digest, new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	}
	return false
}

type stringList []string

func (s *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*s = stringList{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(s))
}

// looseBool accepts true and "true"; some providers send text.
type looseBool bool

func (l *looseBool) UnmarshalJSON(b []byte) error {
	*l = string(b) == "true" || string(b) == `"true"`
	return nil
}

// Claims are the parts of an ID token this app uses.
type Claims struct {
	Issuer            string     `json:"iss"`
	Subject           string     `json:"sub"`
	Audience          stringList `json:"aud"`
	AZP               string     `json:"azp"`
	Nonce             string     `json:"nonce"`
	Expiry            float64    `json:"exp"`
	IssuedAt          float64    `json:"iat"`
	NotBefore         float64    `json:"nbf"`
	Email             string     `json:"email"`
	EmailVerified     looseBool  `json:"email_verified"`
	Name              string     `json:"name"`
	PreferredUsername string     `json:"preferred_username"`
	Groups            stringList `json:"groups"`
}

// parseToken verifies the signature with a key from keys and decodes the
// claims. The claims themselves are checked by validate.
func parseToken(token string, keys func(kid string) ([]jwk, error)) (Claims, error) {
	var c Claims
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return c, errors.New("malformed ID token")
	}
	var raw [3][]byte
	for i := range p {
		b, err := base64.RawURLEncoding.DecodeString(p[i])
		if err != nil {
			return c, errors.New("malformed ID token")
		}
		raw[i] = b
	}
	var h struct {
		Alg, Kid string
		Crit     json.RawMessage
	}
	if json.Unmarshal(raw[0], &h) != nil {
		return c, errors.New("malformed ID token header")
	}
	if h.Alg != "RS256" && h.Alg != "PS256" && h.Alg != "ES256" {
		return c, errors.New("ID token uses an unsupported signature algorithm")
	}
	if h.Crit != nil {
		return c, errors.New("ID token has an unknown critical header")
	}
	list, err := keys(h.Kid)
	if err != nil {
		return c, err
	}
	digest := sha256.Sum256([]byte(p[0] + "." + p[1]))
	for _, k := range list {
		if h.Kid != "" && k.Kid != h.Kid {
			continue
		}
		if pub := k.public(h.Alg); pub != nil && verifySignature(h.Alg, pub, digest[:], raw[2]) {
			if json.Unmarshal(raw[1], &c) != nil {
				return Claims{}, errors.New("malformed ID token claims")
			}
			return c, nil
		}
	}
	return c, errors.New("ID token signature is not valid")
}

func (c Claims) validate(issuer, client, nonce string, now time.Time) error {
	const skew = 60
	t := float64(now.Unix())
	switch {
	case c.Issuer != issuer:
		return errors.New("ID token is from another issuer")
	case !slices.Contains(c.Audience, client):
		return errors.New("ID token is for another application")
	case len(c.Audience) > 1 && c.AZP == "", c.AZP != "" && c.AZP != client:
		return errors.New("ID token was issued to another application")
	case c.Expiry+skew <= t:
		return errors.New("ID token has expired")
	case c.IssuedAt == 0, c.IssuedAt-skew > t, c.NotBefore-skew > t:
		return errors.New("ID token is dated in the future. Check this server's clock")
	case nonce == "" || c.Nonce != nonce:
		return errors.New("ID token belongs to another sign-in")
	case c.Subject == "":
		return errors.New("ID token has no subject")
	}
	return nil
}
