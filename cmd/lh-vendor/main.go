// SPDX-License-Identifier: Apache-2.0

// Command lh-vendor is the vendor tool for keys and license issuing.
package main

import (
	"fmt"
	"os"

	"github.com/mimirsoft/leasehold/internal/version"
)

func main() {
	fmt.Println(version.String("lh-vendor"))
	fmt.Fprintln(os.Stderr, "not implemented yet; see docs/PLAN.md")
	os.Exit(1)
}
