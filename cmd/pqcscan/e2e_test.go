package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestEndToEnd builds the pqcscan binary and runs it against the testdata
// fixtures to verify the full pipeline works end-to-end.
func TestEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping end-to-end test in short mode")
	}

	// Find the repo root (parent of cmd/pqcscan).
	repoRoot := "."
	if _, err := os.Stat("cmd/pqcscan/main.go"); err == nil {
		// We're running from the repo root already.
		repoRoot = "."
	} else if _, err := os.Stat("../cmd/pqcscan/main.go"); err == nil {
		repoRoot = ".."
	} else if _, err := os.Stat("../../cmd/pqcscan/main.go"); err == nil {
		repoRoot = "../.."
	}

	// Build the binary.
	binDir := t.TempDir()
	binPath := filepath.Join(binDir, "pqcscan")

	buildCmd := exec.Command("go", "build", "-o", binPath, "./cmd/pqcscan/")
	buildCmd.Dir = repoRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build failed: %v\n%s", err, out)
	}

	// Run scan against testdata fixtures.
	fixturesDir := filepath.Join(repoRoot, "testdata")
	if _, err := os.Stat(fixturesDir); err != nil {
		t.Skipf("testdata directory not found: %v", err)
	}

	cmd := exec.Command(binPath, "scan", fixturesDir, "--format", "json")
	cmd.Dir = repoRoot
	stdout, err := cmd.Output()
	if err != nil {
		stderr := ""
		if exitErr, ok := err.(*exec.ExitError); ok {
			stderr = string(exitErr.Stderr)
		}
		t.Fatalf("pqcscan scan failed: %v\nstdout: %s\nstderr: %s", err, stdout, stderr)
	}
	out := stdout

	output := string(out)
	if len(strings.TrimSpace(output)) == 0 {
		t.Fatal("expected non-empty output from pqcscan scan")
	}

	// Verify the output is valid JSON with expected structure.
	var result map[string]interface{}
	if err := json.Unmarshal([]byte(output), &result); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, output)
	}
	if _, ok := result["target"]; !ok {
		t.Errorf("expected 'target' field in JSON output")
	}
	if _, ok := result["modules_run"]; !ok {
		t.Errorf("expected 'modules_run' field in JSON output")
	}

	t.Logf("End-to-end output:\n%s", output)
}
