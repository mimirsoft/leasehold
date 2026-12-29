// SPDX-License-Identifier: Apache-2.0

package license

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"strings"
)

// Armor lines of a license block (spec §2).
const (
	BeginLicense   = "-----BEGIN LEASEHOLD LICENSE-----"
	BeginSignature = "-----BEGIN LEASEHOLD SIGNATURE-----"
	EndLicense     = "-----END LEASEHOLD LICENSE-----"
)

// MaxFileSize bounds the input accepted by ParseFile.
const MaxFileSize = 1 << 20

// Block is one license block as found in a file, before verification.
type Block struct {
	// Payload is the raw text between the BEGIN LICENSE and BEGIN SIGNATURE lines.
	Payload   []byte
	Alg       string
	KeyID     string
	Signature []byte
}

// ParseFile splits a license file into its blocks. Text outside blocks is ignored, line
// endings may be LF or CRLF, and a file may contain several blocks. It doesn't verify
// anything; call Verify on each block.
func ParseFile(data []byte) ([]Block, error) {
	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%w: file larger than %d bytes", ErrMalformed, MaxFileSize)
	}
	lines := strings.Split(string(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))), "\n")

	var blocks []Block
	for i := 0; i < len(lines); i++ {
		if trimLine(lines[i]) != BeginLicense {
			continue
		}
		b, next, err := parseBlock(lines, i+1)
		if err != nil {
			return nil, fmt.Errorf("block starting at line %d: %w", i+1, err)
		}
		blocks = append(blocks, b)
		i = next
	}
	if len(blocks) == 0 {
		return nil, fmt.Errorf("%w: no %s line found", ErrMalformed, BeginLicense)
	}
	return blocks, nil
}

// parseBlock parses from the line after BEGIN LICENSE and returns the index of the END line.
func parseBlock(lines []string, start int) (Block, int, error) {
	var b Block
	i := start
	var payload []string
	for ; i < len(lines) && trimLine(lines[i]) != BeginSignature; i++ {
		if l := trimLine(lines[i]); l == BeginLicense || l == EndLicense {
			return b, 0, fmt.Errorf("%w: missing %s line", ErrMalformed, BeginSignature)
		}
		payload = append(payload, lines[i])
	}
	if i == len(lines) {
		return b, 0, fmt.Errorf("%w: missing %s line", ErrMalformed, BeginSignature)
	}
	b.Payload = []byte(strings.Join(payload, "\n"))

	fields := map[string]string{}
	for i++; i < len(lines) && trimLine(lines[i]) != EndLicense; i++ {
		line := trimLine(lines[i])
		if line == "" {
			continue
		}
		if line == BeginLicense || line == BeginSignature {
			return b, 0, fmt.Errorf("%w: missing %s line", ErrMalformed, EndLicense)
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return b, 0, fmt.Errorf("%w: signature line %q is not \"name: value\"", ErrMalformed, line)
		}
		name = strings.ToLower(strings.TrimSpace(name))
		if _, dup := fields[name]; dup {
			return b, 0, fmt.Errorf("%w: duplicate signature field %q", ErrMalformed, name)
		}
		fields[name] = strings.TrimSpace(value)
	}
	if i == len(lines) {
		return b, 0, fmt.Errorf("%w: missing %s line", ErrMalformed, EndLicense)
	}
	for _, name := range []string{"alg", "key-id", "sig"} {
		if fields[name] == "" {
			return b, 0, fmt.Errorf("%w: missing signature field %q", ErrMalformed, name)
		}
	}
	sig, err := base64.StdEncoding.DecodeString(fields["sig"])
	if err != nil {
		return b, 0, fmt.Errorf("%w: sig is not standard base64: %w", ErrMalformed, err)
	}
	b.Alg, b.KeyID, b.Signature = fields["alg"], fields["key-id"], sig
	return b, i, nil
}

func trimLine(s string) string {
	return strings.TrimRight(s, " \t")
}

// formatBlock renders one license block.
func formatBlock(payload []byte, keyID string, sig []byte) []byte {
	var b bytes.Buffer
	b.WriteString(BeginLicense + "\n")
	b.Write(payload)
	b.WriteString("\n" + BeginSignature + "\n")
	b.WriteString("alg: " + AlgEd25519 + "\n")
	b.WriteString("key-id: " + keyID + "\n")
	b.WriteString("sig: " + base64.StdEncoding.EncodeToString(sig) + "\n")
	b.WriteString(EndLicense + "\n")
	return b.Bytes()
}
