// Script: generate_catalog.go
//
// This script prints a disclaimer noting that the crypto library catalog
// (pkg/crypto/catalog.go) is currently hardcoded from upstream survey data
// but can be regenerated from upstream sources such as:
//
//   - CryptoDeps output format
//   - PQC-LEO library survey
//   - NIST PQC project pages
//
// Usage: go run scripts/generate_catalog.go
//
// The output is informational only; it does not overwrite catalog.go.
// Regeneration would involve fetching the upstream data and regenerating
// the Catalog map in pkg/crypto/catalog.go.

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stdout, "=============================================================")
	fmt.Fprintln(os.Stdout, "PQC Crypto Library Catalog — Generator Script")
	fmt.Fprintln(os.Stdout, "=============================================================")
	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, "DISCLAIMER: The crypto library catalog in pkg/crypto/catalog.go")
	fmt.Fprintln(os.Stdout, "is currently hardcoded based on upstream survey data.")
	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, "Upstream sources that may be used for regeneration:")
	fmt.Fprintln(os.Stdout, "  - CryptoDeps output format (https://example.com/cryptodeps)")
	fmt.Fprintln(os.Stdout, "  - PQC-LEO library survey (https://github.com/pqc-leo)")
	fmt.Fprintln(os.Stdout, "  - NIST Post-Quantum Cryptography project pages")
	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, "To regenerate:")
	fmt.Fprintln(os.Stdout, "  1. Fetch the latest upstream data")
	fmt.Fprintln(os.Stdout, "  2. Transform entries into Catalog map format")
	fmt.Fprintln(os.Stdout, "  3. Run: go generate ./pkg/crypto/...")
	fmt.Fprintln(os.Stdout)
	fmt.Fprintln(os.Stdout, "No files were modified by this run.")
	fmt.Fprintln(os.Stdout, "=============================================================")
}
