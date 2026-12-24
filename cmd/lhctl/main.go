// SPDX-License-Identifier: Apache-2.0

// Command lhctl is the customer-side admin CLI for leaseholdd.
package main

import (
	"fmt"
	"os"

	"github.com/mimirsoft/leasehold/internal/version"
)

func main() {
	fmt.Println(version.String("lhctl"))
	fmt.Fprintln(os.Stderr, "not implemented yet; see docs/PLAN.md")
	os.Exit(1)
}
