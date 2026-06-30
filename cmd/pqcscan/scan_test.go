package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/scanner"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// slowModule is a test module that sleeps to verify timeout behaviour.
type slowModule struct{}

func (slowModule) Name() string               { return "slowmod" }
func (slowModule) TargetKinds() []target.Kind { return []target.Kind{target.Filesystem} }
func (slowModule) Scan(ctx context.Context, _ config.Module, _ target.Target) ([]model.Finding, error) {
	select {
	case <-time.After(10 * time.Second):
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// countingModule is a test module that records how many times Scan is called.
type countingModule struct {
	calls int
}

func (c *countingModule) Name() string               { return "countmod" }
func (c *countingModule) TargetKinds() []target.Kind { return []target.Kind{target.Filesystem} }
func (c *countingModule) Scan(_ context.Context, _ config.Module, _ target.Target) ([]model.Finding, error) {
	c.calls++
	return []model.Finding{
		{
			ID:           "countmod:finding:1",
			Module:       "countmod",
			Severity:     model.SeverityInfo,
			Title:        "test finding",
			DiscoveredAt: time.Now().UTC(),
		},
	}, nil
}

// hostModule is a test module that only accepts Host targets.
type hostModule struct{}

func (hostModule) Name() string               { return "hostmod" }
func (hostModule) TargetKinds() []target.Kind { return []target.Kind{target.Host} }
func (hostModule) Scan(_ context.Context, _ config.Module, _ target.Target) ([]model.Finding, error) {
	return []model.Finding{
		{
			ID:           "hostmod:finding:1",
			Module:       "hostmod",
			Severity:     model.SeverityMedium,
			Title:        "host finding",
			DiscoveredAt: time.Now().UTC(),
		},
	}, nil
}

// resetRegistryForTest clears and re-sets the global registry for isolated tests.
func resetRegistryForTest() {
	registry := scanner.List()
	_ = registry // We need a different approach since registry is unexported
}

func TestScanCommandDispatch(t *testing.T) {
	// Create a temp directory as the scan target so resolveTargetKind
	// returns Filesystem.
	tmpDir := t.TempDir()

	cm := &countingModule{}
	scanner.Register(cm)
	t.Cleanup(func() {
		// We cannot unregister from the global registry, but this is fine
		// since the name is unique to this test.
	})

	buf := new(bytes.Buffer)
	errBuf := new(bytes.Buffer)

	cmd := newScanCommand()
	cmd.SetOut(buf)
	cmd.SetErr(errBuf)
	cmd.SetArgs([]string{tmpDir})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan command failed: %v", err)
	}

	if cm.calls == 0 {
		t.Error("expected countmod.Scan to be called at least once, got 0 calls")
	}
}

func TestScanTimeout(t *testing.T) {
	tmpDir := t.TempDir()

	// Register the slow module
	sm := slowModule{}
	scanner.Register(sm)
	t.Cleanup(func() {
		// Cannot unregister; name is unique.
	})

	buf := new(bytes.Buffer)
	errBuf := new(bytes.Buffer)

	cmd := newScanCommand()
	cmd.SetOut(buf)
	cmd.SetErr(errBuf)
	// Set a very short timeout so the slow module is cancelled
	cmd.SetArgs([]string{"--timeout", "50ms", tmpDir})

	// The command should NOT return an error — module timeouts are handled
	// gracefully as warnings.
	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan command should not fail on timeout: %v", err)
	}

	// The slow module should have produced a warning on stderr.
	errOutput := errBuf.String()
	if !strings.Contains(errOutput, "slowmod") {
		t.Errorf("expected warning about slowmod on stderr, got: %s", errOutput)
	}
}

func TestScanResultJSON(t *testing.T) {
	tmpDir := t.TempDir()
	outputPath := filepath.Join(tmpDir, "result.json")

	buf := new(bytes.Buffer)
	errBuf := new(bytes.Buffer)

	cmd := newScanCommand()
	cmd.SetOut(buf)
	cmd.SetErr(errBuf)
	cmd.SetArgs([]string{"--output", outputPath, tmpDir})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("scan command failed: %v", err)
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}

	var result model.ScanResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}

	if result.Target != tmpDir {
		t.Errorf("got target %q, want %q", result.Target, tmpDir)
	}
	if result.Started.IsZero() || result.Finished.IsZero() {
		t.Error("expected non-zero started/finished times")
	}
	if result.Finished.Before(result.Started) {
		t.Error("finished time should not be before started time")
	}
}

func TestResolveTargetKind(t *testing.T) {
	tests := []struct {
		input string
		want  target.Kind
	}{
		{"example.com:443", target.Host},
		{"192.168.1.1:22", target.Host},
		{"https://example.com", target.Host},
		{"http://example.com", target.Host},
		{"git@github.com:org/repo.git", target.Repo},
		{"ssh://git@github.com/org/repo.git", target.Repo},
		{"report.pdf", target.Document},
		{"notes.md", target.Document},
		{"readme.txt", target.Document},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := resolveTargetKind(tt.input)
			if got != tt.want {
				t.Errorf("resolveTargetKind(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestResolveTargetKindFilesystem(t *testing.T) {
	tmpDir := t.TempDir()
	got := resolveTargetKind(tmpDir)
	if got != target.Filesystem {
		t.Errorf("resolveTargetKind(%q) = %v, want %v", tmpDir, got, target.Filesystem)
	}
}

func TestResolveTargetKindRepo(t *testing.T) {
	tmpDir := t.TempDir()
	// Simulate a git repo by creating .git directory
	gitDir := filepath.Join(tmpDir, ".git")
	if err := os.Mkdir(gitDir, 0755); err != nil {
		t.Fatalf("create .git dir: %v", err)
	}
	got := resolveTargetKind(tmpDir)
	if got != target.Repo {
		t.Errorf("resolveTargetKind(%q) = %v, want %v", tmpDir, got, target.Repo)
	}
}
