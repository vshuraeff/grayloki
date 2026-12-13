package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
)

// maxTokenBytes bounds the work spent on a token before its signature is checked.
const maxTokenBytes = 8 << 10

var b64 = base64.RawURLEncoding.Strict()

type jwsHeader struct {
	Alg  string          `json:"alg"`
	Kid  string          `json:"kid"`
	Crit json.RawMessage `json:"crit"`
}

type claims struct {
	Iss             string   `json:"iss"`
	Sub             string   `json:"sub"`
	Identifier      string   `json:"identifier"`
	Aud             audience `json:"aud"`
	Exp             *float64 `json:"exp"`
	Nbf             *float64 `json:"nbf"`
	Type            string   `json:"type"`
	AuthenticatedBy string   `json:"authenticatedBy"`
	Username        string   `json:"username"`
	Email           string   `json:"email"`
}

// audience accepts the string or array forms of the aud claim.
type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// verifyToken checks a compact ES256 JWS and returns its claims only after the
// signature verified against a key from the JWKS.
func (v *Verifier) verifyToken(ctx context.Context, token string) (claims, error) {
	if len(token) > maxTokenBytes || !compactChars(token) {
		return claims{}, errMalformed
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims{}, errMalformed
	}
	rawHeader, err1 := b64.DecodeString(parts[0])
	payload, err2 := b64.DecodeString(parts[1])
	sig, err3 := b64.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return claims{}, errMalformed
	}
	var h jwsHeader
	if err := json.Unmarshal(rawHeader, &h); err != nil {
		return claims{}, errMalformed
	}
	if h.Alg != "ES256" {
		return claims{}, errAlg
	}
	if h.Kid == "" || h.Crit != nil {
		return claims{}, errMalformed
	}
	if len(sig) != 64 {
		return claims{}, errSignature
	}
	key, err := v.keys.lookup(ctx, h.Kid)
	if err != nil {
		return claims{}, err
	}
	digest := sha256.Sum256([]byte(token[:len(parts[0])+1+len(parts[1])]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(key, digest[:], r, s) {
		return claims{}, errSignature
	}
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return claims{}, errMalformed
	}
	return c, nil
}

// compactChars admits only the base64url alphabet and the segment dots; the
// base64 decoder alone would skip CR and LF.
func compactChars(s string) bool {
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
		default:
			return false
		}
	}
	return true
}
