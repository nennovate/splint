package verifier

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"strings"
)

// A signed object is at most 256 KiB, apart from an envelope, which is at most 3 MiB so it can carry a
// thread body of 1 MiB. The cap is the one for the type the reader expects.
const (
	maxCompact  = 256 * 1024
	maxEnvelope = 3 * 1024 * 1024
)

// b64 decodes base64url with no padding, in its one spelling.
func b64(s string) ([]byte, error) {
	// The decoder skips line breaks, which would give one value two spellings.
	if strings.ContainsAny(s, "\r\n=") {
		return nil, Malformed
	}
	out, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, Malformed
	}
	return out, nil
}

func hashHex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Point is a public key as the protocol spells it: 65 bytes, uncompressed.
type Point []byte

func parsePoint(s string) (Point, error) {
	raw, err := b64(s)
	if err != nil || len(raw) != 65 || raw[0] != 4 {
		return nil, Malformed
	}
	return raw, nil
}

func (p Point) String() string { return base64.RawURLEncoding.EncodeToString(p) }

// verify checks an ES256 signature. A point that isn't on the curve verifies nothing.
func (p Point) verify(input []byte, sig []byte) bool {
	if _, err := ecdh.P256().NewPublicKey(p); err != nil || len(sig) != 64 {
		return false
	}
	key := ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(p[1:33]), Y: new(big.Int).SetBytes(p[33:])}
	digest := sha256.Sum256(input)
	return ecdsa.Verify(&key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// Signed is a compact JWS whose header and encoding have been checked, not yet its signature.
type Signed struct {
	Compact string
	Input   string // header and payload, as signed
	Payload []byte
	Body    Value
	sig     []byte // r then s
}

// ID is the hex SHA-256 of the payload bytes as sent.
func (s Signed) ID() string { return hashHex(s.Payload) }

// InputHash is the hash of the signing input, which an ID's next statement names.
func (s Signed) InputHash() string { return hashHex([]byte(s.Input)) }

func readSigned(compact, typ string) (Signed, error) {
	limit := maxCompact
	if typ == "splint-envelope" {
		limit = maxEnvelope
	}
	if len(compact) > limit {
		return Signed{}, Malformed
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		return Signed{}, Malformed
	}
	header, err := b64(parts[0])
	if err != nil || string(header) != `{"alg":"ES256","typ":"`+typ+`"}` {
		return Signed{}, Malformed
	}
	payload, err := b64(parts[1])
	if err != nil {
		return Signed{}, Malformed
	}
	sig, err := b64(parts[2])
	if err != nil || len(sig) != 64 {
		return Signed{}, Malformed
	}
	return Signed{Compact: compact, Input: parts[0] + "." + parts[1], Payload: payload, sig: sig}, nil
}

// check says whether key made this signature.
func (s Signed) check(key Point) error {
	if key.verify([]byte(s.Input), s.sig) {
		return nil
	}
	return BadSignature
}

// open checks the header and the signature under key, then parses the payload.
func open(compact, typ string, key Point) (Signed, error) {
	s, err := readSigned(compact, typ)
	if err != nil {
		return Signed{}, err
	}
	if err := s.check(key); err != nil {
		return Signed{}, err
	}
	if s.Body, err = parsePayload(s.Payload); err != nil {
		return Signed{}, err
	}
	return s, nil
}
