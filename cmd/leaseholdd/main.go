// SPDX-License-Identifier: Apache-2.0

// Command leaseholdd is the Leasehold license server.
package main

import (
	"fmt"
	"os"

	"github.com/mimirsoft/leasehold/internal/version"
)

func main() {
	fmt.Println(version.String("leaseholdd"))
	fmt.Fprintln(os.Stderr, "not implemented yet; see docs/PLAN.md")
	os.Exit(1)
}
