package verifier

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

// Bug caught: a reader that holds an envelope to the 256 KiB every other object is held to, so it
// refuses one carrying a thread body the protocol allows, or that reads one past 3 MiB. The longest
// genuine envelope of at most 3 MiB is read, and the shortest past it is refused.
func TestAnEnvelopeMayBeUpTo3MiB(t *testing.T) {
	const limit = 3 * 1024 * 1024 // the protocol's number, written out rather than read from the code
	keys := make([]*ecdsa.PrivateKey, 3)
	points := make([]string, 3)
	for n := range keys {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		point, err := key.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		keys[n], points[n] = key, base64.RawURLEncoding.EncodeToString(point)
	}
	backup, _ := b64(points[2])
	event := `{"v":4,"alg":"ES256","key":"` + points[0] + `","seal":"` + points[1] +
		`","recovery":{"rule":"backup_key","commitment":"` + hashHex(backup) + `"}}`
	sender, err := ReadIdentity(base64.RawURLEncoding.EncodeToString([]byte(event)))
	if err != nil {
		t.Fatal(err)
	}
	signed := func(bodyLen int) string {
		payload := `{"v":1,"sender":"` + sender.ID + `","recipient":"` + sender.ID + `","body":"` +
			strings.Repeat("a", bodyLen) + `","created_at":1000,"expires_at":4600,"nonce":""}`
		input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"splint-envelope"}`)) +
			"." + base64.RawURLEncoding.EncodeToString([]byte(payload))
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, keys[0], digest[:])
		if err != nil {
			t.Fatal(err)
		}
		signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		return input + "." + base64.RawURLEncoding.EncodeToString(signature)
	}
	// The longest body whose envelope fits, found by halving; base64 skips some lengths, so no
	// envelope is exactly one character past the cap.
	fits, over := 0, limit
	for over-fits > 1 {
		middle := fits + (over-fits)/2
		if len(signed(middle)) <= limit {
			fits = middle
		} else {
			over = middle
		}
	}
	largest, smallestOver := signed(fits), signed(over)
	if len(largest) != limit || len(smallestOver) > limit+3 {
		t.Fatalf("halving missed the edge: %d and %d", len(largest), len(smallestOver))
	}
	if _, err := VerifyEnvelope(largest, sender, 1000); err != nil {
		t.Errorf("an envelope of %d characters: %v", len(largest), err)
	}
	if _, err := VerifyEnvelope(smallestOver, sender, 1000); err != Malformed {
		t.Errorf("an envelope of %d characters: %v, want malformed", len(smallestOver), err)
	}
}
