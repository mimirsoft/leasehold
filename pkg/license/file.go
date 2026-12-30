// SPDX-License-Identifier: Apache-2.0

package license

import (
	"fmt"

	"github.com/mimirsoft/leasehold/internal/armor"
)

// Label is the armor label of license blocks.
const Label = "LICENSE"

// Armor lines of a license block (spec §2).
var (
	BeginLicense   = armor.Begin(Label)
	BeginSignature = armor.BeginSignature
	EndLicense     = armor.End(Label)
)

// MaxFileSize bounds the input accepted by ParseFile.
const MaxFileSize = armor.MaxFileSize

// Block is one license block as found in a file, before verification.
type Block = armor.Block

// ParseFile splits a license file into its blocks. Text outside blocks is ignored, line
// endings may be LF or CRLF, and a file may contain several blocks. It doesn't verify
// anything; call Verify on each block.
func ParseFile(data []byte) ([]Block, error) {
	blocks, err := armor.Parse(data, Label)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return blocks, nil
}

func formatBlock(payload []byte, keyID string, sig []byte) []byte {
	return armor.Format(Label, payload, AlgEd25519, keyID, sig)
}
