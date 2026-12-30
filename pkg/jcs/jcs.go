// SPDX-License-Identifier: Apache-2.0

// Package jcs implements the JSON Canonicalization Scheme (RFC 8785) for the restricted
// JSON profile used by Leasehold's signed documents.
//
// The profile accepts objects, arrays, strings, booleans, null, and integers within
// ±(2^53−1). It rejects fractions, exponents, negative zero, duplicate object keys,
// invalid UTF-8, and lone UTF-16 surrogates. Within this profile canonicalization is a
// pure function of the parsed value: documents that differ only in whitespace, key
// order, or string escaping canonicalize to identical bytes.
package jcs

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxSafeInteger is the largest integer magnitude allowed (2^53−1): the range in which
// every mainstream JSON implementation represents integers exactly.
const MaxSafeInteger = 1<<53 - 1

// MaxDepth is the maximum nesting depth of objects and arrays.
const MaxDepth = 32

// Errors returned by Parse and Encode. Returned errors wrap one of these; test with
// errors.Is.
var (
	ErrSyntax          = errors.New("jcs: invalid JSON")
	ErrDuplicateKey    = errors.New("jcs: duplicate object key")
	ErrFloat           = errors.New("jcs: non-integer number not allowed")
	ErrIntegerRange    = errors.New("jcs: integer outside ±(2^53-1)")
	ErrInvalidUTF8     = errors.New("jcs: invalid UTF-8")
	ErrLoneSurrogate   = errors.New("jcs: lone UTF-16 surrogate")
	ErrTooDeep         = errors.New("jcs: nesting too deep")
	ErrUnsupportedType = errors.New("jcs: unsupported value type")
)

// Parse parses data as exactly one JSON value in the restricted profile. Objects are
// returned as map[string]any, arrays as []any, integers as int64, and strings,
// booleans, and null as string, bool, and nil.
func Parse(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, ErrInvalidUTF8
	}
	p := parser{data: data}
	p.skipWS()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.data) {
		return nil, p.fail("trailing data after JSON value")
	}
	return v, nil
}

// Encode returns the RFC 8785 canonical form of v. v must be built from the types Parse
// returns; int is also accepted for convenience.
func Encode(v any) ([]byte, error) {
	return appendValue(nil, v)
}

// Transform parses data and returns its canonical form.
func Transform(data []byte) ([]byte, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return Encode(v)
}

type parser struct {
	data []byte
	pos  int
}

func (p *parser) fail(format string, args ...any) error {
	return fmt.Errorf("%w at offset %d: %s", ErrSyntax, p.pos, fmt.Sprintf(format, args...))
}

func (p *parser) peekIs(c byte) bool {
	return p.pos < len(p.data) && p.data[p.pos] == c
}

func (p *parser) skipWS() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) value(depth int) (any, error) {
	if p.pos >= len(p.data) {
		return nil, p.fail("unexpected end of input")
	}
	switch c := p.data[p.pos]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.str()
	case c == '-' || isDigit(c):
		return p.number()
	case c == 't':
		return true, p.literal("true")
	case c == 'f':
		return false, p.literal("false")
	case c == 'n':
		return nil, p.literal("null")
	default:
		return nil, p.fail("unexpected character %q", c)
	}
}

func (p *parser) literal(lit string) error {
	if !bytes.HasPrefix(p.data[p.pos:], []byte(lit)) {
		return p.fail("invalid literal")
	}
	p.pos += len(lit)
	return nil
}

func (p *parser) object(depth int) (any, error) {
	if depth >= MaxDepth {
		return nil, fmt.Errorf("%w at offset %d", ErrTooDeep, p.pos)
	}
	p.pos++ // '{'
	m := map[string]any{}
	p.skipWS()
	if p.peekIs('}') {
		p.pos++
		return m, nil
	}
	for {
		if !p.peekIs('"') {
			return nil, p.fail("expected object key")
		}
		keyPos := p.pos
		key, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := m[key]; dup {
			return nil, fmt.Errorf("%w %q at offset %d", ErrDuplicateKey, key, keyPos)
		}
		p.skipWS()
		if !p.peekIs(':') {
			return nil, p.fail("expected ':'")
		}
		p.pos++
		p.skipWS()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		m[key] = v
		p.skipWS()
		switch {
		case p.peekIs(','):
			p.pos++
			p.skipWS()
		case p.peekIs('}'):
			p.pos++
			return m, nil
		default:
			return nil, p.fail("expected ',' or '}'")
		}
	}
}

func (p *parser) array(depth int) (any, error) {
	if depth >= MaxDepth {
		return nil, fmt.Errorf("%w at offset %d", ErrTooDeep, p.pos)
	}
	p.pos++ // '['
	a := []any{}
	p.skipWS()
	if p.peekIs(']') {
		p.pos++
		return a, nil
	}
	for {
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
		p.skipWS()
		switch {
		case p.peekIs(','):
			p.pos++
			p.skipWS()
		case p.peekIs(']'):
			p.pos++
			return a, nil
		default:
			return nil, p.fail("expected ',' or ']'")
		}
	}
}

func (p *parser) str() (string, error) {
	p.pos++ // opening quote
	var b strings.Builder
	for {
		if p.pos >= len(p.data) {
			return "", p.fail("unterminated string")
		}
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c == '\\':
			if err := p.escape(&b); err != nil {
				return "", err
			}
		case c < 0x20:
			return "", p.fail("unescaped control character in string")
		default:
			b.WriteByte(c) // input is valid UTF-8, so bytes can be copied as-is
			p.pos++
		}
	}
}

func (p *parser) escape(b *strings.Builder) error {
	p.pos++ // backslash
	if p.pos >= len(p.data) {
		return p.fail("unterminated escape")
	}
	c := p.data[p.pos]
	p.pos++
	switch c {
	case '"', '\\', '/':
		b.WriteByte(c)
	case 'b':
		b.WriteByte('\b')
	case 'f':
		b.WriteByte('\f')
	case 'n':
		b.WriteByte('\n')
	case 'r':
		b.WriteByte('\r')
	case 't':
		b.WriteByte('\t')
	case 'u':
		r, err := p.hex4()
		if err != nil {
			return err
		}
		if utf16.IsSurrogate(r) {
			if r >= 0xDC00 || !bytes.HasPrefix(p.data[p.pos:], []byte(`\u`)) {
				return fmt.Errorf("%w at offset %d", ErrLoneSurrogate, p.pos)
			}
			p.pos += 2
			lo, err := p.hex4()
			if err != nil {
				return err
			}
			if lo < 0xDC00 || lo > 0xDFFF {
				return fmt.Errorf("%w at offset %d", ErrLoneSurrogate, p.pos)
			}
			r = utf16.DecodeRune(r, lo)
		}
		b.WriteRune(r)
	default:
		return p.fail("invalid escape \\%c", c)
	}
	return nil
}

func (p *parser) hex4() (rune, error) {
	if p.pos+4 > len(p.data) {
		return 0, p.fail("truncated \\u escape")
	}
	var r rune
	for _, c := range p.data[p.pos : p.pos+4] {
		var d byte
		switch {
		case c >= '0' && c <= '9':
			d = c - '0'
		case c >= 'a' && c <= 'f':
			d = c - 'a' + 10
		case c >= 'A' && c <= 'F':
			d = c - 'A' + 10
		default:
			return 0, p.fail("invalid hex digit in \\u escape")
		}
		r = r<<4 | rune(d)
	}
	p.pos += 4
	return r, nil
}

func (p *parser) number() (any, error) {
	start := p.pos
	if p.data[p.pos] == '-' {
		p.pos++
	}
	switch {
	case p.peekIs('0'):
		p.pos++
	case p.pos < len(p.data) && p.data[p.pos] >= '1' && p.data[p.pos] <= '9':
		for p.pos < len(p.data) && isDigit(p.data[p.pos]) {
			p.pos++
		}
	default:
		return nil, p.fail("invalid number")
	}
	if p.pos < len(p.data) {
		switch c := p.data[p.pos]; {
		case c == '.' || c == 'e' || c == 'E':
			return nil, fmt.Errorf("%w at offset %d", ErrFloat, start)
		case isDigit(c):
			return nil, p.fail("leading zero in number")
		}
	}
	text := string(p.data[start:p.pos])
	if text == "-0" {
		return nil, p.fail("negative zero not allowed")
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil || n > MaxSafeInteger || n < -MaxSafeInteger {
		return nil, fmt.Errorf("%w at offset %d", ErrIntegerRange, start)
	}
	return n, nil
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func appendValue(b []byte, v any) ([]byte, error) {
	switch v := v.(type) {
	case nil:
		return append(b, "null"...), nil
	case bool:
		if v {
			return append(b, "true"...), nil
		}
		return append(b, "false"...), nil
	case int64:
		return appendInt(b, v)
	case int:
		return appendInt(b, int64(v))
	case string:
		return appendString(b, v)
	case []any:
		b = append(b, '[')
		for i, e := range v {
			if i > 0 {
				b = append(b, ',')
			}
			var err error
			if b, err = appendValue(b, e); err != nil {
				return nil, err
			}
		}
		return append(b, ']'), nil
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		b = append(b, '{')
		for i, k := range keys {
			if i > 0 {
				b = append(b, ',')
			}
			var err error
			if b, err = appendString(b, k); err != nil {
				return nil, err
			}
			b = append(b, ':')
			if b, err = appendValue(b, v[k]); err != nil {
				return nil, err
			}
		}
		return append(b, '}'), nil
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedType, v)
	}
}

func appendInt(b []byte, n int64) ([]byte, error) {
	if n > MaxSafeInteger || n < -MaxSafeInteger {
		return nil, ErrIntegerRange
	}
	return strconv.AppendInt(b, n, 10), nil
}

// appendString escapes exactly as ECMAScript JSON.stringify does (RFC 8785 §3.2.2.2):
// quote, backslash, and control characters are escaped; everything else is literal UTF-8.
func appendString(b []byte, s string) ([]byte, error) {
	if !utf8.ValidString(s) {
		return nil, ErrInvalidUTF8
	}
	const hex = "0123456789abcdef"
	b = append(b, '"')
	for _, r := range s {
		switch r {
		case '"':
			b = append(b, `\"`...)
		case '\\':
			b = append(b, `\\`...)
		case '\b':
			b = append(b, `\b`...)
		case '\f':
			b = append(b, `\f`...)
		case '\n':
			b = append(b, `\n`...)
		case '\r':
			b = append(b, `\r`...)
		case '\t':
			b = append(b, `\t`...)
		default:
			if r < 0x20 {
				b = append(b, '\\', 'u', '0', '0', hex[r>>4], hex[r&0xF])
			} else {
				b = utf8.AppendRune(b, r)
			}
		}
	}
	return append(b, '"'), nil
}

// compareUTF16 orders strings by their UTF-16 code units, as RFC 8785 §3.2.3 requires.
func compareUTF16(a, b string) int {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	return slices.Compare(ua, ub)
}

// ErrKeyCase is returned by CheckSnakeCaseKeys.
var ErrKeyCase = errors.New("jcs: object key is not lowercase snake_case")

var snakeKeyRe = regexp.MustCompile(`^[a-z0-9_]+$`)

// CheckSnakeCaseKeys requires lowercase snake_case keys in every object of a parsed
// value, except inside the values of the named free-form keys (for example "metadata").
// encoding/json matches struct fields case-insensitively, so without this check a
// signed payload holding both "count" and "Count" could be read differently by
// different implementations.
func CheckSnakeCaseKeys(v any, freeForm ...string) error {
	return checkKeys(v, false, freeForm)
}

func checkKeys(v any, exempt bool, freeForm []string) error {
	switch v := v.(type) {
	case map[string]any:
		for k, child := range v {
			if !exempt && !snakeKeyRe.MatchString(k) {
				return fmt.Errorf("%w: %q", ErrKeyCase, k)
			}
			if err := checkKeys(child, slices.Contains(freeForm, k), freeForm); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := checkKeys(child, false, freeForm); err != nil {
				return err
			}
		}
	}
	return nil
}
