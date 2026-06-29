package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestVersionCLI(t *testing.T) {
	var buf bytes.Buffer
	root := &cobra.Command{Use: "pqcscan"}
	root.AddCommand(newVersionCommand())
	root.SetOut(&buf)
	root.SetArgs([]string{"version"})

	if err := root.Execute(); err != nil {
		t.Fatalf("execute: %v", err)
	}

	got := strings.TrimSpace(buf.String())
	want := "pqcscan version dev"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
