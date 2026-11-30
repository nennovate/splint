package verifier

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// seeds gives every string found in the vectors, so each fuzzer starts from real inputs.
func seeds(f *testing.F) {
	files, _ := filepath.Glob("../../spec/vectors/*.json")
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			f.Fatal(err)
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			f.Fatal(err)
		}
		walkStrings(doc, func(s string) { f.Add(s) })
	}
}

func walkStrings(v any, add func(string)) {
	switch v := v.(type) {
	case string:
		add(v)
	case []any:
		for _, item := range v {
			walkStrings(item, add)
		}
	case map[string]any:
		for _, item := range v {
			walkStrings(item, add)
		}
	}
}

// A payload that parses has exactly one encoding, which is the bytes it came from.
func FuzzPayload(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, s string) {
		v, err := parsePayload([]byte(s))
		if err == nil && !bytes.Equal(v.Encoded(), []byte(s)) {
			t.Fatalf("parsed %q but encodes as %q", s, v.Encoded())
		}
	})
}

func FuzzIdentity(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, s string) {
		id, err := ReadIdentity(s)
		if err == nil && (len(id.Keys) != id.Recoveries()+1 || !isID(id.ID)) {
			t.Fatalf("read %q inconsistently", s)
		}
	})
}

func FuzzEnvelope(f *testing.F) {
	seeds(f)
	sender, err := ReadIdentity("eyJ2Ijo0LCJhbGciOiJFUzI1NiIsImtleSI6IkJLQ095R2R1NmhwaXNzdHJ5S1V3QjAyRk9TT0lpczJ3b0Q2SlBWbzdGbmhqNUtBaUpRdkZPZDhpUHBHdS1qMnBrRjRfVDRoemJqQllKYjBPNnlTNHNPOCIsInNlYWwiOiJCSlFWLUM2RWlhU0ZzZU1RUVZTbS1iYU95eTNTLUNUSmhnaEZpTjdlNWZvMTh1TzVMNUt2ZFJwNG91bnRIQ3h4U1VEd2k0RG9sSjlIMGxkOFFZUTlUVlkiLCJyZWNvdmVyeSI6eyJydWxlIjoiYmFja3VwX2tleSIsImNvbW1pdG1lbnQiOiJjMDBlMTQ0NjBlZjlmODBiZWE1YzlmZTA1ZDA5ZWUwNDY1M2Q5MzM0MTFhZTQ4NjEwZWE4ODRmY2I4Y2FmYjdlIn19")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = VerifyEnvelope(s, sender, 1793750400)
	})
}

func FuzzSigned(f *testing.F) {
	seeds(f)
	f.Fuzz(func(t *testing.T, s string) {
		for _, typ := range []string{"splint-envelope", "splint-recovery", "splint-key-add", "splint-key-remove", "splint-recovery-rule"} {
			if signed, err := readSigned(s, typ); err == nil {
				_, _ = parsePayload(signed.Payload)
			}
		}
		_, _, _ = ParseAddress(s)
	})
}
