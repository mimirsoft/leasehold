// SPDX-License-Identifier: Apache-2.0

package license

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// The shared test vectors in testdata/license are the cross-language contract for the
// license format (spec §8). Every SDK must produce the results listed in manifest.json.
// Regenerate with `make vectors` after an intentional format change.

var updateVectors = flag.Bool("update", false, "rewrite testdata/license vectors")

const vectorDir = "../../testdata/license"

type vectorManifest struct {
	Description     string   `json:"description"`
	VendorPublicKey string   `json:"vendor_public_key"`
	Vectors         []vector `json:"vectors"`
}

type vector struct {
	File string `json:"file"`
	// Expect has one result per license block, or a single result if the file fails to parse.
	Expect []string `json:"expect"`
	Note   string   `json:"note"`
}

// resultCode maps an error to the language-neutral result names used in manifest.json.
func resultCode(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrMalformed):
		return "malformed"
	case errors.Is(err, ErrUnsupportedAlg):
		return "unsupported_alg"
	case errors.Is(err, ErrUnknownKey):
		return "unknown_key"
	case errors.Is(err, ErrBadSignature):
		return "bad_signature"
	case errors.Is(err, ErrUnsupportedVersion):
		return "unsupported_version"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	default:
		return "error: " + err.Error()
	}
}

func buildVectors(t *testing.T) (map[string][]byte, vectorManifest) {
	t.Helper()
	valid := mustSign(t, sampleLicense())
	second := sampleLicense()
	second.LicenseID = "01JFX3K9Q2V7T8M4N6P0R5S1W4"
	second.Features = second.Features[:1]

	files := map[string][]byte{}
	var vectors []vector
	add := func(name, note string, data []byte, expect ...string) {
		files[name] = data
		vectors = append(vectors, vector{File: name, Expect: expect, Note: note})
	}

	add("valid.lic", "Reference license as produced by the signer.", valid, "ok")
	add("valid-crlf.lic", "CRLF line endings.", bytes.ReplaceAll(valid, []byte("\n"), []byte("\r\n")), "ok")
	add("valid-reformatted.lic", "Payload compacted with keys in reverse order, plus text around the block. The signature covers the canonical form, so this still verifies.",
		append([]byte("Your Acme license follows.\n\n"), reformatPayload(t, valid)...), "ok")
	add("bundle.lic", "Two license blocks in one file.", append(append([]byte{}, valid...), mustSign(t, second)...), "ok", "ok")
	add("tampered-count.lic", "Seat count changed from 5 to 50 after signing.", mustReplace(t, valid, `"count": 5,`, `"count": 50,`), "bad_signature")
	add("float.lic", "A floating-point number is outside the restricted JSON profile.", insertPayloadLine(t, valid, `"x": 1.5,`), "malformed")
	add("duplicate-key.lic", "Duplicate object key.", insertPayloadLine(t, valid, `"vendor": "evil",`), "malformed")
	add("unknown-key-id.lic", "Signature names a key-id that the verifier doesn't trust.",
		mustReplace(t, valid, "key-id: "+KeyID(vendorPub), "key-id: 0000000000000000"), "unknown_key")
	add("unsupported-alg.lic", "Signature algorithm other than ed25519.", mustReplace(t, valid, "alg: ed25519", "alg: rsa-pss"), "unsupported_alg")
	add("wrong-domain.lic", "Signed over the canonical payload without the leasehold-license-v1 domain prefix.",
		signWithoutDomain(t, sampleLicense()), "bad_signature")
	add("format-v2.lic", "Validly signed, but format_version 2.", signMap(t, func(m map[string]any) { m["format_version"] = 2 }), "unsupported_version")
	add("uppercase-key.lic", "Validly signed, but contains a schema key that isn't lowercase snake_case.",
		signMap(t, func(m map[string]any) { m["Vendor"] = "acme" }), "invalid")
	add("truncated.lic", "END line missing.", bytes.TrimSuffix(valid, []byte(EndLicense+"\n")), "malformed")

	return files, vectorManifest{
		Description:     "Leasehold license format v1 test vectors. Verify each file with vendor_public_key as the only trusted key and compare results.",
		VendorPublicKey: EncodePublicKey(vendorPub),
		Vectors:         vectors,
	}
}

func TestVectors(t *testing.T) {
	files, manifest := buildVectors(t)
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	files["manifest.json"] = append(manifestJSON, '\n')

	if *updateVectors {
		if err := os.MkdirAll(vectorDir, 0o750); err != nil {
			t.Fatal(err)
		}
		for name, data := range files {
			if err := os.WriteFile(filepath.Join(vectorDir, name), data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Golden check: the committed vectors must match what this implementation produces.
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(vectorDir, name))
		if err != nil {
			t.Fatalf("%v (run `make vectors` to generate)", err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from generated output; run `make vectors` if the change is intended", name)
		}
	}

	// Conformance check, driven by the files on disk exactly as another SDK would be.
	var onDisk vectorManifest
	raw, err := os.ReadFile(filepath.Join(vectorDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(onDisk.VendorPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	r, err := NewKeyRing(pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range onDisk.Vectors {
		data, err := os.ReadFile(filepath.Join(vectorDir, v.File))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		blocks, err := ParseFile(data)
		if err != nil {
			got = []string{resultCode(err)}
		}
		for _, b := range blocks {
			_, err := Verify(b, r)
			got = append(got, resultCode(err))
		}
		if !slices.Equal(got, v.Expect) {
			t.Errorf("%s: got %v, want %v", v.File, got, v.Expect)
		}
	}
}
