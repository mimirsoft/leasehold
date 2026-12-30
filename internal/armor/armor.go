// SPDX-License-Identifier: Apache-2.0

// Package armor reads and writes Leasehold's text envelope for signed documents:
//
//	-----BEGIN LEASEHOLD <LABEL>-----
//	<payload: pretty-printed canonical JSON>
//	-----BEGIN LEASEHOLD SIGNATURE-----
//	alg: <algorithm>
//	key-id: <key id>
//	sig: <standard base64 signature>
//	-----END LEASEHOLD <LABEL>-----
//
// Text outside blocks is ignored, line endings may be LF or CRLF, and a file may hold
// several blocks (license format spec §2).
package armor

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// BeginSignature separates a payload from its signature fields.
const BeginSignature = "-----BEGIN LEASEHOLD SIGNATURE-----"

// MaxFileSize bounds the input accepted by Parse.
const MaxFileSize = 1 << 20

// Begin returns the first line of a block with the given label.
func Begin(label string) string { return "-----BEGIN LEASEHOLD " + label + "-----" }

// End returns the last line of a block with the given label.
func End(label string) string { return "-----END LEASEHOLD " + label + "-----" }

// Block is one parsed block, before verification.
type Block struct {
	// Payload is the raw text between the BEGIN and BEGIN SIGNATURE lines.
	Payload   []byte
	Alg       string
	KeyID     string
	Signature []byte
}

// ErrNoBlock is returned when data contains no block with the requested label.
var ErrNoBlock = errors.New("no block found")

// Parse returns every block with the given label.
func Parse(data []byte, label string) ([]Block, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("file larger than %d bytes", MaxFileSize)
	}
	begin, end := Begin(label), End(label)
	lines := strings.Split(string(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))), "\n")

	var blocks []Block
	for i := 0; i < len(lines); i++ {
		if trimLine(lines[i]) != begin {
			continue
		}
		b, next, err := parseBlock(lines, i+1, begin, end)
		if err != nil {
			return nil, fmt.Errorf("block starting at line %d: %w", i+1, err)
		}
		blocks = append(blocks, b)
		i = next
	}
	if len(blocks) == 0 {
		return nil, fmt.Errorf("%w: no %s line", ErrNoBlock, begin)
	}
	return blocks, nil
}

func parseBlock(lines []string, start int, begin, end string) (Block, int, error) {
	var b Block
	i := start
	var payload []string
	for ; i < len(lines) && trimLine(lines[i]) != BeginSignature; i++ {
		if l := trimLine(lines[i]); l == begin || l == end {
			return b, 0, fmt.Errorf("missing %s line", BeginSignature)
		}
		payload = append(payload, lines[i])
	}
	if i == len(lines) {
		return b, 0, fmt.Errorf("missing %s line", BeginSignature)
	}
	b.Payload = []byte(strings.Join(payload, "\n"))

	fields := map[string]string{}
	for i++; i < len(lines) && trimLine(lines[i]) != end; i++ {
		line := trimLine(lines[i])
		if line == "" {
			continue
		}
		if line == begin || line == BeginSignature {
			return b, 0, fmt.Errorf("missing %s line", end)
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return b, 0, fmt.Errorf("signature line %q is not \"name: value\"", line)
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if _, dup := fields[name]; dup {
			return b, 0, fmt.Errorf("duplicate signature field %q", name)
		}
		fields[name] = strings.TrimSpace(value)
	}
	if i == len(lines) {
		return b, 0, fmt.Errorf("missing %s line", end)
	}
	for _, name := range []string{"alg", "key-id", "sig"} {
		if fields[name] == "" {
			return b, 0, fmt.Errorf("missing signature field %q", name)
		}
	}
	sig, err := base64.StdEncoding.DecodeString(fields["sig"])
	if err != nil {
		return b, 0, fmt.Errorf("sig is not standard base64: %w", err)
	}
	b.Alg, b.KeyID, b.Signature = fields["alg"], fields["key-id"], sig
	return b, i, nil
}

func trimLine(s string) string {
	return strings.TrimRight(s, " \t")
}

// Format renders one block.
func Format(label string, payload []byte, alg, keyID string, sig []byte) []byte {
	var b bytes.Buffer
	b.WriteString(Begin(label) + "\n")
	b.Write(payload)
	b.WriteString("\n" + BeginSignature + "\n")
	b.WriteString("alg: " + alg + "\n")
	b.WriteString("key-id: " + keyID + "\n")
	b.WriteString("sig: " + base64.StdEncoding.EncodeToString(sig) + "\n")
	b.WriteString(End(label) + "\n")
	return b.Bytes()
}
