// SPDX-License-Identifier: Apache-2.0

package license

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mimirsoft/leasehold/pkg/jcs"
)

// Deterministic test keys. Never use fixed seeds outside tests.
var (
	vendorPriv  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x01}, 32))
	vendorPub   = vendorPriv.Public().(ed25519.PublicKey)
	otherPriv   = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x09}, 32))
	instancePub = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x02}, 32)).Public().(ed25519.PublicKey)
	renewalPub  = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x03}, 32)).Public().(ed25519.PublicKey)
)

func ts(s string) Time {
	t, err := time.Parse(TimeLayout, s)
	if err != nil {
		panic(err)
	}
	return Time{t}
}

func tp(s string) *Time { t := ts(s); return &t }

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func hash16(b byte) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{b}, 16)) }

func sampleLicense() *License {
	return &License{
		FormatVersion: 1,
		LicenseID:     "01JFX3K9Q2V7T8M4N6P0R5S1W3",
		Vendor:        "acme",
		Product:       "solver",
		Customer:      Customer{ID: "cust-1234", Name: "Example Corp"},
		IssuedAt:      ts("2027-01-01T00:00:00Z"),
		NotBefore:     tp("2027-01-01T00:00:00Z"),
		NotAfter:      tp("2027-12-31T23:59:59Z"),
		Binding: Binding{
			Type:        BindingServer,
			InstanceKey: PublicKey{Alg: AlgEd25519, Key: b64(instancePub)},
			HostID: HostID{
				Scheme: HostIDScheme,
				Components: []HostComponent{
					{Kind: "smbios-uuid", Hash: hash16(1)},
					{Kind: "disk-serial", Hash: hash16(2)},
					{Kind: "machine-id", Hash: hash16(3)},
				},
				Policy: MatchPolicy{MinScore: 6, RequireStrong: true, AllowVirtual: true},
			},
			OnFork: OnForkWarn,
		},
		Features: []Feature{
			{Name: "solver-pro", VersionMax: "2027.06", Count: 5, DupGroup: DupGroupUserHost,
				Attributes: map[string]string{"max_cores": "64", "Edition": "Pro <&>"}},
			{Name: "solver-basic", Count: 20, NotAfter: tp("2027-06-30T23:59:59Z")},
		},
		Renewal:  &Renewal{PeriodDays: 30, RenewalKey: PublicKey{Alg: AlgEd25519, Key: b64(renewalPub)}},
		Metadata: map[string]string{"order": "PO-778"},
	}
}

func mustSign(t testing.TB, l *License) []byte {
	t.Helper()
	data, err := Sign(l, vendorPriv)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return data
}

func ring(t testing.TB) *KeyRing {
	t.Helper()
	r, err := NewKeyRing(vendorPub)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// verifyOne parses data, requires exactly one block, and verifies it.
func verifyOne(t testing.TB, data []byte) (*Verified, error) {
	t.Helper()
	blocks, err := ParseFile(data)
	if err != nil {
		return nil, err
	}
	if len(blocks) != 1 {
		t.Fatalf("got %d blocks, want 1", len(blocks))
	}
	return Verify(blocks[0], ring(t))
}

func TestSignVerifyRoundTrip(t *testing.T) {
	want := sampleLicense()
	v, err := verifyOne(t, mustSign(t, want))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if v.KeyID != KeyID(vendorPub) {
		t.Errorf("KeyID = %s, want %s", v.KeyID, KeyID(vendorPub))
	}
	gotJSON, _ := json.Marshal(v.License)
	wantJSON, _ := json.Marshal(want)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Errorf("round trip mismatch:\n got %s\nwant %s", gotJSON, wantJSON)
	}
}

func TestSignIsDeterministic(t *testing.T) {
	if a, b := mustSign(t, sampleLicense()), mustSign(t, sampleLicense()); !bytes.Equal(a, b) {
		t.Fatal("signing the same license twice produced different files")
	}
}

func TestVerifyToleratesTransport(t *testing.T) {
	signed := mustSign(t, sampleLicense())
	tests := map[string][]byte{
		"crlf":             bytes.ReplaceAll(signed, []byte("\n"), []byte("\r\n")),
		"surrounding text": append(append([]byte("Dear customer, your license:\n\n"), signed...), "\nThanks!\n"...),
		"trailing spaces":  bytes.ReplaceAll(signed, []byte(EndLicense), []byte(EndLicense+"  \t")),
		"reformatted":      reformatPayload(t, signed),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyOne(t, data); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

func TestVerifyRejects(t *testing.T) {
	signed := mustSign(t, sampleLicense())
	otherSigned, err := Sign(sampleLicense(), otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
		want error
	}{
		{"tampered count", mustReplace(t, signed, `"count": 5,`, `"count": 50,`), ErrBadSignature},
		{"tampered expiry", mustReplace(t, signed, `2027-12-31T23:59:59Z`, `2099-12-31T23:59:59Z`), ErrBadSignature},
		{"float added", insertPayloadLine(t, signed, `"x": 1.5,`), ErrMalformed},
		{"duplicate key", insertPayloadLine(t, signed, `"vendor": "evil",`), ErrMalformed},
		{"untrusted key", otherSigned, ErrUnknownKey},
		{"alg changed", mustReplace(t, signed, "alg: ed25519", "alg: rsa"), ErrUnsupportedAlg},
		{"short signature", mustReplaceSig(t, signed, b64([]byte("short"))), ErrBadSignature},
		{"wrong domain", signWithoutDomain(t, sampleLicense()), ErrBadSignature},
		{"format version 2", signMap(t, func(m map[string]any) { m["format_version"] = 2 }), ErrUnsupportedVersion},
		{"uppercase schema key", signMap(t, func(m map[string]any) { m["Vendor"] = "acme" }), ErrInvalid},
		{"wrong field type", signMap(t, func(m map[string]any) { m["product"] = 7 }), ErrInvalid},
		{"signed but invalid", signMap(t, func(m map[string]any) { m["vendor"] = "ACME!" }), ErrInvalid},
		{"payload not object", signRaw(t, `[1,2,3]`), ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := verifyOne(t, tt.data)
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestParseFileMalformed(t *testing.T) {
	signed := string(mustSign(t, sampleLicense()))
	lines := strings.Split(strings.TrimSuffix(signed, "\n"), "\n")
	without := func(prefix string) string {
		var out []string
		for _, l := range lines {
			if !strings.HasPrefix(l, prefix) {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	tests := map[string]string{
		"no block":         "just some text\n",
		"missing end":      without(EndLicense),
		"missing sig line": without(BeginSignature),
		"missing sig":      without("sig:"),
		"missing key-id":   without("key-id:"),
		"bad base64":       strings.Replace(signed, "sig: ", "sig: !!", 1),
		"duplicate field":  strings.Replace(signed, "alg: ed25519", "alg: ed25519\nalg: ed25519", 1),
		"not name:value":   strings.Replace(signed, "alg: ed25519", "alg ed25519", 1),
		"oversized":        strings.Repeat(" ", MaxFileSize+1),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseFile([]byte(data)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("error = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestParseFileBundle(t *testing.T) {
	second := sampleLicense()
	second.LicenseID = "01JFX3K9Q2V7T8M4N6P0R5S1W4"
	data := append(mustSign(t, sampleLicense()), mustSign(t, second)...)
	blocks, err := ParseFile(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 2 {
		t.Fatalf("got %d blocks, want 2", len(blocks))
	}
	for i, b := range blocks {
		if _, err := Verify(b, ring(t)); err != nil {
			t.Errorf("block %d: %v", i, err)
		}
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*License)
		want   error
	}{
		{"ok", func(*License) {}, nil},
		{"ok without optional fields", func(l *License) {
			l.NotBefore, l.NotAfter, l.Renewal, l.Metadata, l.Binding.OnFork = nil, nil, nil, nil, ""
		}, nil},
		{"ok with ecdsa instance key", func(l *License) { l.Binding.InstanceKey = p256Key(t) }, nil},
		{"version", func(l *License) { l.FormatVersion = 2 }, ErrUnsupportedVersion},
		{"vendor charset", func(l *License) { l.Vendor = "Acme" }, ErrInvalid},
		{"empty license id", func(l *License) { l.LicenseID = "" }, ErrInvalid},
		{"missing issued_at", func(l *License) { l.IssuedAt = Time{} }, ErrInvalid},
		{"window inverted", func(l *License) { l.NotAfter = tp("2026-01-01T00:00:00Z") }, ErrInvalid},
		{"binding type", func(l *License) { l.Binding.Type = "node" }, ErrInvalid},
		{"instance key alg", func(l *License) { l.Binding.InstanceKey.Alg = "rsa" }, ErrInvalid},
		{"instance key length", func(l *License) { l.Binding.InstanceKey.Key = b64([]byte("short")) }, ErrInvalid},
		{"p256 not on curve", func(l *License) {
			l.Binding.InstanceKey = PublicKey{Alg: AlgECDSAP256, Key: b64(append([]byte{4}, bytes.Repeat([]byte{1}, 64)...))}
		}, ErrInvalid},
		{"on_fork", func(l *License) { l.Binding.OnFork = "ignore" }, ErrInvalid},
		{"hostid scheme", func(l *License) { l.Binding.HostID.Scheme = "lh2" }, ErrInvalid},
		{"no components", func(l *License) { l.Binding.HostID.Components = nil }, ErrInvalid},
		{"bad hash", func(l *License) { l.Binding.HostID.Components[0].Hash = "abc" }, ErrInvalid},
		{"min_score", func(l *License) { l.Binding.HostID.Policy.MinScore = 0 }, ErrInvalid},
		{"no features", func(l *License) { l.Features = nil }, ErrInvalid},
		{"duplicate feature", func(l *License) { l.Features[1].Name = l.Features[0].Name }, ErrInvalid},
		{"negative count", func(l *License) { l.Features[0].Count = -1 }, ErrInvalid},
		{"bad version_max", func(l *License) { l.Features[0].VersionMax = "1.x" }, ErrInvalid},
		{"dup_group", func(l *License) { l.Features[0].DupGroup = "team" }, ErrInvalid},
		{"renewal too short", func(l *License) { l.Renewal.PeriodDays = 6 }, ErrInvalid},
		{"renewal too long", func(l *License) { l.Renewal.PeriodDays = 366 }, ErrInvalid},
		{"supersedes id", func(l *License) { l.Supersedes = []string{"bad id"} }, ErrInvalid},
		{"metadata value size", func(l *License) { l.Metadata["x"] = strings.Repeat("a", 1025) }, ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l := sampleLicense()
			tt.mutate(l)
			if err := l.Validate(); !errors.Is(err, tt.want) {
				t.Fatalf("Validate() = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestValidateReportsAllProblems(t *testing.T) {
	l := sampleLicense()
	l.Vendor, l.Product = "X", "Y"
	err := l.Validate()
	if err == nil || !strings.Contains(err.Error(), "vendor") || !strings.Contains(err.Error(), "product") {
		t.Fatalf("Validate() = %v, want both vendor and product reported", err)
	}
}

func TestTimeStrict(t *testing.T) {
	for _, s := range []string{`"2027-01-01T00:00:00.5Z"`, `"2027-01-01T00:00:00+00:00"`, `"2027-01-01"`, `1700000000`} {
		var tm Time
		if err := json.Unmarshal([]byte(s), &tm); err == nil {
			t.Errorf("Unmarshal(%s) accepted", s)
		}
	}
	if _, err := json.Marshal(Time{time.Date(2027, 1, 1, 0, 0, 0, 5, time.UTC)}); err == nil {
		t.Error("Marshal accepted sub-second time")
	}
	if got := NewTime(time.Date(2027, 1, 1, 5, 0, 0, 999, time.FixedZone("x", 3600))); got.Format(TimeLayout) != "2027-01-01T04:00:00Z" {
		t.Errorf("NewTime = %s", got.Format(TimeLayout))
	}
}

func TestCheckFeature(t *testing.T) {
	l := sampleLicense()
	at := func(s string) time.Time { return ts(s).Time }
	tests := []struct {
		name, feature, version, now string
		want                        error
	}{
		{"ok", "solver-pro", "2027.06", "2027-03-01T00:00:00Z", nil},
		{"ok older version", "solver-pro", "2026.12.3", "2027-03-01T00:00:00Z", nil},
		{"ok no version check", "solver-pro", "", "2027-03-01T00:00:00Z", nil},
		{"version too new", "solver-pro", "2027.7", "2027-03-01T00:00:00Z", ErrVersionNotCovered},
		{"not yet valid", "solver-pro", "", "2026-12-31T23:59:59Z", ErrNotYetValid},
		{"license expired", "solver-pro", "", "2028-01-01T00:00:00Z", ErrExpired},
		{"feature expired", "solver-basic", "", "2027-07-01T00:00:00Z", ErrExpired},
		{"unknown feature", "solver-ultra", "", "2027-03-01T00:00:00Z", ErrFeatureNotLicensed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := l.CheckFeature(tt.feature, tt.version, at(tt.now)); !errors.Is(err, tt.want) {
				t.Fatalf("CheckFeature = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"2027.06", "2027.6", 0},
		{"2027.6.0", "2027.6", 0},
		{"2027.10", "2027.9", 1},
		{"2027.06", "2027.5", 1},
		{"1", "1.0.1", -1},
	}
	for _, tt := range tests {
		got, err := CompareVersions(tt.a, tt.b)
		if err != nil || got != tt.want {
			t.Errorf("CompareVersions(%q, %q) = %d, %v; want %d", tt.a, tt.b, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "1.", ".1", "1.a", "-1", "+1", "1.2.3.4.5.6.7.8.9", "99999999999999999999"} {
		if _, err := CompareVersions(bad, "1"); err == nil {
			t.Errorf("CompareVersions(%q) accepted", bad)
		}
	}
}

func TestPublicKeyText(t *testing.T) {
	s := EncodePublicKey(vendorPub)
	got, err := ParsePublicKey("  " + s + "\n")
	if err != nil || !got.Equal(vendorPub) {
		t.Fatalf("ParsePublicKey(EncodePublicKey) = %v, %v", got, err)
	}
	for _, bad := range []string{b64(vendorPub), "lhpub1:!!", "lhpub1:" + b64([]byte("short"))} {
		if _, err := ParsePublicKey(bad); err == nil {
			t.Errorf("ParsePublicKey(%q) accepted", bad)
		}
	}
	if _, err := NewKeyRing(ed25519.PublicKey("short")); err == nil {
		t.Error("NewKeyRing accepted a short key")
	}
}

func FuzzParseAndVerify(f *testing.F) {
	f.Add(mustSign(f, sampleLicense()))
	f.Add([]byte(BeginLicense + "\n{}\n" + BeginSignature + "\nalg: ed25519\nkey-id: x\nsig: AA==\n" + EndLicense))
	r := ring(f)
	f.Fuzz(func(_ *testing.T, data []byte) {
		blocks, err := ParseFile(data)
		if err != nil {
			return
		}
		for _, b := range blocks {
			_, _ = Verify(b, r)
		}
	})
}

// --- helpers that build altered files ---

func mustReplace(t testing.TB, data []byte, old, repl string) []byte {
	t.Helper()
	if !bytes.Contains(data, []byte(old)) {
		t.Fatalf("test setup: %q not found in signed file", old)
	}
	return bytes.Replace(data, []byte(old), []byte(repl), 1)
}

func mustReplaceSig(t testing.TB, data []byte, sig string) []byte {
	t.Helper()
	lines := strings.Split(string(data), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "sig: ") {
			lines[i] = "sig: " + sig
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

// insertPayloadLine adds a raw line right after the payload's opening brace.
func insertPayloadLine(t testing.TB, data []byte, line string) []byte {
	t.Helper()
	return mustReplace(t, data, BeginLicense+"\n{\n", BeginLicense+"\n{\n  "+line+"\n")
}

func signRaw(t testing.TB, raw string) []byte {
	t.Helper()
	data, err := signPayload([]byte(raw), vendorPriv)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// signMap signs the sample license after an arbitrary change to its JSON form,
// bypassing validation.
func signMap(t testing.TB, mutate func(map[string]any)) []byte {
	t.Helper()
	raw, err := json.Marshal(sampleLicense())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	mutate(m)
	raw, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return signRaw(t, string(raw))
}

// signWithoutDomain signs the canonical payload without the domain prefix.
func signWithoutDomain(t testing.TB, l *License) []byte {
	t.Helper()
	good := mustSign(t, l)
	blocks, err := ParseFile(good)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := jcs.Transform(blocks[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	return mustReplaceSig(t, good, b64(ed25519.Sign(vendorPriv, canonical)))
}

// reformatPayload rewrites the payload compactly with object keys in reverse order. The
// result must still verify, because the signature covers the canonical form.
func reformatPayload(t testing.TB, data []byte) []byte {
	t.Helper()
	blocks, err := ParseFile(data)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(blocks[0].Payload, &v); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	writeReversed(&b, v)
	return bytes.Replace(data, blocks[0].Payload, []byte(b.String()), 1)
}

func writeReversed(b *strings.Builder, v any) {
	switch v := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		slices.Reverse(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteByte(':')
			writeReversed(b, v[k])
		}
		b.WriteByte('}')
	case []any:
		b.WriteByte('[')
		for i, e := range v {
			if i > 0 {
				b.WriteByte(',')
			}
			writeReversed(b, e)
		}
		b.WriteByte(']')
	default:
		eb, _ := json.Marshal(v)
		b.Write(eb)
	}
}

func p256Key(t testing.TB) PublicKey {
	t.Helper()
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return PublicKey{Alg: AlgECDSAP256, Key: b64(k.PublicKey().Bytes())}
}
