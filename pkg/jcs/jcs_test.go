// SPDX-License-Identifier: Apache-2.0

package jcs

import (
	"errors"
	"strings"
	"testing"
)

func TestTransform(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"whitespace removed", " { \"b\" : 1 ,\n\t\"a\" : [ true , false , null ] } ", `{"a":[true,false,null],"b":1}`},
		{"empty containers", `{"a":{},"b":[]}`, `{"a":{},"b":[]}`},
		{"nested key sort", `{"z":{"y":1,"x":2},"a":0}`, `{"a":0,"z":{"x":2,"y":1}}`},
		// RFC 8785 §3.2.3 sorting example: ordering is by UTF-16 code units, so the
		// emoji (surrogate D83D) sorts before U+FB33.
		{
			"rfc8785 utf16 sort",
			`{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Hebrew Letter Dalet With Dagesh","1":"One","\ud83d\ude00":"Emoji: Grinning Face","\u0080":"Control","\u00f6":"Latin Small Letter O With Diaeresis"}`,
			"{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u0080\":\"Control\",\"\u00f6\":\"Latin Small Letter O With Diaeresis\",\"\u20ac\":\"Euro Sign\",\"\U0001F600\":\"Emoji: Grinning Face\",\"\ufb33\":\"Hebrew Letter Dalet With Dagesh\"}",
		},
		{"short escapes kept", `"\b\f\n\r\t\"\\"`, `"\b\f\n\r\t\"\\"`},
		{"solidus unescaped", `"a\/b"`, `"a/b"`},
		{"other controls lowercase hex", `"\u000F\u001f\u0000"`, `"\u000f\u001f\u0000"`},
		{"non-ascii literal", `"\u00e9\u20AC\u2028"`, "\"\u00e9\u20ac\u2028\""},
		{"surrogate pair", `"\uD83D\uDE00"`, "\"\U0001F600\""},
		{"integers", `[0,-1,9007199254740991,-9007199254740991]`, `[0,-1,9007199254740991,-9007199254740991]`},
		{"top-level scalar", `  42 `, `42`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Transform([]byte(tt.in))
			if err != nil {
				t.Fatalf("Transform: %v", err)
			}
			if string(got) != tt.want {
				t.Fatalf("Transform =\n  %s\nwant\n  %s", got, tt.want)
			}
		})
	}
}

func TestTransformRejects(t *testing.T) {
	tests := []struct {
		name, in string
		want     error
	}{
		{"fraction", `{"a":1.0}`, ErrFloat},
		{"exponent", `[1e3]`, ErrFloat},
		{"negative exponent", `[-2E-1]`, ErrFloat},
		{"too large", `9007199254740992`, ErrIntegerRange},
		{"too small", `-9007199254740992`, ErrIntegerRange},
		{"int64 overflow", `99999999999999999999`, ErrIntegerRange},
		{"negative zero", `-0`, ErrSyntax},
		{"leading zero", `01`, ErrSyntax},
		{"bare minus", `-`, ErrSyntax},
		{"duplicate key", `{"a":1,"a":2}`, ErrDuplicateKey},
		{"duplicate key via escape", `{"a":1,"\u0061":2}`, ErrDuplicateKey},
		{"lone high surrogate", `"\uD83D"`, ErrLoneSurrogate},
		{"lone low surrogate", `"\uDE00"`, ErrLoneSurrogate},
		{"high then non-low", `"\uD83D\u0041"`, ErrLoneSurrogate},
		{"invalid utf8", "\"\xff\"", ErrInvalidUTF8},
		{"raw control char", "\"a\nb\"", ErrSyntax},
		{"invalid escape", `"\x41"`, ErrSyntax},
		{"bad hex", `"\u12G4"`, ErrSyntax},
		{"trailing data", `{} {}`, ErrSyntax},
		{"trailing comma object", `{"a":1,}`, ErrSyntax},
		{"trailing comma array", `[1,]`, ErrSyntax},
		{"unterminated", `{"a":"b`, ErrSyntax},
		{"empty", ``, ErrSyntax},
		{"bad literal", `tru`, ErrSyntax},
		{"single quotes", `{'a':1}`, ErrSyntax},
		{"too deep", strings.Repeat("[", MaxDepth+1) + strings.Repeat("]", MaxDepth+1), ErrTooDeep},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Transform([]byte(tt.in))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Transform(%q) error = %v, want %v", tt.in, err, tt.want)
			}
		})
	}
}

func TestMaxDepthAccepted(t *testing.T) {
	in := strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth)
	if _, err := Transform([]byte(in)); err != nil {
		t.Fatalf("depth %d rejected: %v", MaxDepth, err)
	}
}

func TestEncodeRejects(t *testing.T) {
	tests := []struct {
		name string
		v    any
		want error
	}{
		{"float", 1.5, ErrUnsupportedType},
		{"out of range", int64(MaxSafeInteger + 1), ErrIntegerRange},
		{"invalid utf8 string", "\xff", ErrInvalidUTF8},
		{"invalid utf8 key", map[string]any{"\xff": 1}, ErrInvalidUTF8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Encode(tt.v); !errors.Is(err, tt.want) {
				t.Fatalf("Encode error = %v, want %v", err, tt.want)
			}
		})
	}
}

func FuzzTransform(f *testing.F) {
	for _, s := range []string{`{"b":1,"a":[true,null,"x"]}`, `"\uD83D\uDE00"`, `[1,-2,{"\u0000":""}]`, `{}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		out, err := Transform(data)
		if err != nil {
			return
		}
		again, err := Transform(out)
		if err != nil {
			t.Fatalf("canonical output does not re-parse: %v\n%s", err, out)
		}
		if string(again) != string(out) {
			t.Fatalf("canonicalization not idempotent:\n%s\n%s", out, again)
		}
	})
}

func TestCheckSnakeCaseKeys(t *testing.T) {
	ok := `{"a_1":{"b":[{"c":1}]},"metadata":{"Free Form":"x"}}`
	v, _ := Parse([]byte(ok))
	if err := CheckSnakeCaseKeys(v, "metadata"); err != nil {
		t.Errorf("valid keys rejected: %v", err)
	}
	// The exemption covers only the free-form object's own keys, not objects nested in it.
	for _, bad := range []string{`{"Count":1}`, `{"a":{"b-c":1}}`, `{"a":[{"X":1}]}`, `{"metadata":{"x":{"Y":1}}}`} {
		v, _ := Parse([]byte(bad))
		if err := CheckSnakeCaseKeys(v, "metadata"); !errors.Is(err, ErrKeyCase) {
			t.Errorf("CheckSnakeCaseKeys(%s) = %v", bad, err)
		}
	}
}
