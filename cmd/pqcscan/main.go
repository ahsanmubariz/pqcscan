// Command pqcscan is the Post-Quantum Cryptography assessment CLI.
package main

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"

	_ "github.com/pqc-assessment/pqcscan/pkg/modules/fs"
)

// version is set at build time via -ldflags. The default is a
// developer-oriented placeholder.
var version = "dev"

func main() {
	root := &cobra.Command{
		Use:   "pqcscan",
		Short: "Post-Quantum Cryptography assessment tool",
		Long: "pqcscan orchestrates Post-Quantum Cryptography assessment across" +
			" source code, TLS/SSH endpoints, dependencies, binaries, and" +
			" documents, and exports CycloneDX CBOM + HTML/Markdown reports.",
	}

	root.AddCommand(newVersionCommand())

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func newVersionCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the pqcscan version",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "pqcscan version %s\n", version)
		},
	}
}
