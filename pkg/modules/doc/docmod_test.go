package doc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

const testDataDir = "testdata/doc"

// TestDocMarkdown verifies that scanning a Markdown file with crypto
// references produces findings for the expected algorithms.
func TestDocMarkdown(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	path := filepath.Join(testDataDir, "sample.md")
	trg := target.Target{Kind: target.Document, Location: path}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(findings) == 0 {
		t.Fatal("expected at least 1 finding from sample.md, got 0")
	}

	// Verify that RSA, AES, and ML-KEM are all detected.
	found := map[string]bool{}
	for _, f := range findings {
		algo := f.Asset.Metadata["algorithm"]
		switch algo {
		case "RSA", "AES", "ML-KEM", "ML-DSA", "ECDH", "SHA-256", "Ed25519":
			found[algo] = true
		}
		if f.Asset.Type != "document" {
			t.Errorf("finding %q: asset type = %q, want document", f.ID, f.Asset.Type)
		}
		if f.Module != "doc" {
			t.Errorf("finding %q: module = %q, want doc", f.ID, f.Module)
		}
	}

	expected := []string{"RSA", "AES", "ML-KEM", "ML-DSA", "ECDH", "SHA-256", "Ed25519"}
	for _, algo := range expected {
		if !found[algo] {
			t.Errorf("expected finding for %s in sample.md, not found", algo)
		}
	}

	// Classical algorithms should have high severity.
	for _, f := range findings {
		if f.Asset.Metadata["tag"] == "classical" && f.Severity != model.SeverityHigh {
			t.Errorf("classical finding %q: severity = %q, want high", f.ID, f.Severity)
		}
		if f.Asset.Metadata["tag"] == "pqc" && f.Severity != model.SeverityInfo {
			t.Errorf("pqc finding %q: severity = %q, want info", f.ID, f.Severity)
		}
	}
}

// TestDocPDF verifies that scanning a PDF file with crypto references
// produces findings for the expected algorithms.
func TestDocPDF(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	path := filepath.Join(testDataDir, "sample.pdf")
	trg := target.Target{Kind: target.Document, Location: path}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(findings) == 0 {
		t.Fatal("expected at least 1 finding from sample.pdf, got 0")
	}

	found := map[string]bool{}
	for _, f := range findings {
		algo := f.Asset.Metadata["algorithm"]
		switch algo {
		case "RSA", "AES", "ML-KEM", "ML-DSA", "ECDH", "SHA-256", "Ed25519":
			found[algo] = true
		}
		if !strings.Contains(f.Asset.Location, "sample.pdf") {
			t.Errorf("finding %q: location = %q, want to contain sample.pdf", f.ID, f.Asset.Location)
		}
	}

	expected := []string{"RSA", "AES", "ML-KEM", "ML-DSA", "ECDH", "SHA-256", "Ed25519"}
	for _, algo := range expected {
		if !found[algo] {
			t.Errorf("expected finding for %s in sample.pdf, not found", algo)
		}
	}
}

// TestDocSnippetContext verifies that findings include surrounding context
// snippets of the expected length.
func TestDocSnippetContext(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	path := filepath.Join(testDataDir, "sample.md")
	trg := target.Target{Kind: target.Document, Location: path}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	if len(findings) == 0 {
		t.Fatal("expected findings to check snippets, got 0")
	}

	for _, f := range findings {
		snippet, ok := f.Asset.Metadata["snippet"]
		if !ok {
			t.Errorf("finding %q: missing snippet in metadata", f.ID)
			continue
		}
		if snippet == "" {
			t.Errorf("finding %q: empty snippet", f.ID)
			continue
		}
		// Snippet should contain the matched text.
		match := f.Asset.Metadata["match"]
		if !strings.Contains(snippet, match) {
			t.Errorf("finding %q: snippet %q does not contain match %q", f.ID, snippet, match)
		}
		// Snippet length should be bounded: match length + 2*snippetRadius + 2 (for ellipsis).
		maxLen := len(match) + 2*snippetRadius + 10 // 10 for two "..." markers
		if len(snippet) > maxLen {
			t.Errorf("finding %q: snippet length %d exceeds max %d", f.ID, len(snippet), maxLen)
		}
	}
}

// TestDocDirectoryScan verifies that scanning a directory processes all
// supported files within it.
func TestDocDirectoryScan(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	trg := target.Target{Kind: target.Document, Location: testDataDir}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}

	// Should find results from all three files.
	if len(findings) < 10 {
		t.Errorf("expected at least 10 findings from directory scan, got %d", len(findings))
	}

	// Verify findings come from all three file types.
	sources := map[string]bool{}
	for _, f := range findings {
		if strings.Contains(f.Asset.Location, "sample.md") {
			sources["md"] = true
		}
		if strings.Contains(f.Asset.Location, "sample.txt") {
			sources["txt"] = true
		}
		if strings.Contains(f.Asset.Location, "sample.pdf") {
			sources["pdf"] = true
		}
	}
	for _, ext := range []string{"md", "txt", "pdf"} {
		if !sources[ext] {
			t.Errorf("no findings from sample.%s in directory scan", ext)
		}
	}
}

// TestDocDisabledModule verifies that a disabled module returns no findings.
func TestDocDisabledModule(t *testing.T) {
	mod := NewDefault()
	cfg := config.Module{Enabled: false}
	path := filepath.Join(testDataDir, "sample.md")
	trg := target.Target{Kind: target.Document, Location: path}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("disabled module returned %d findings, want 0", len(findings))
	}
}

// TestDocUnsupportedExtension verifies that unsupported file extensions
// are silently skipped.
func TestDocUnsupportedExtension(t *testing.T) {
	dir := t.TempDir()
	// Create a file with an unsupported extension containing crypto text.
	unsupported := filepath.Join(dir, "notes.docx")
	if err := os.WriteFile(unsupported, []byte("We use RSA-2048 for signing."), 0o644); err != nil {
		t.Fatalf("write unsupported file: %v", err)
	}

	mod := NewDefault()
	cfg := config.Module{Enabled: true}
	trg := target.Target{Kind: target.Document, Location: dir}

	findings, err := mod.Scan(context.Background(), cfg, trg)
	if err != nil {
		t.Fatalf("Scan returned error: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected 0 findings for unsupported extension, got %d", len(findings))
	}
}

// TestDocSnippetAround verifies the snippetAround helper produces correct
// windows.
func TestDocSnippetAround(t *testing.T) {
	line := "We use RSA-2048 for signing and AES-256-GCM for encryption."
	// Match "RSA-2048" at index 7, end at index 15.
	snippet := snippetAround(line, 7, 15)

	// Should contain the match.
	if !strings.Contains(snippet, "RSA-2048") {
		t.Errorf("snippet %q does not contain match", snippet)
	}
	// Should contain surrounding context.
	if !strings.Contains(snippet, "use ") {
		t.Errorf("snippet %q missing preceding context", snippet)
	}
	if !strings.Contains(snippet, " for") {
		t.Errorf("snippet %q missing following context", snippet)
	}
}

// TestSnippetAtLineStart verifies snippetAround handles matches at the start
// of a line (no leading ellipsis).
func TestSnippetAtLineStart(t *testing.T) {
	line := "RSA-2048 is used for signing."
	snippet := snippetAround(line, 0, 8)
	// No leading ellipsis since match is at start.
	if strings.HasPrefix(snippet, "...") {
		t.Errorf("snippet at line start should not have leading ellipsis: %q", snippet)
	}
	if !strings.Contains(snippet, "RSA-2048") {
		t.Errorf("snippet %q does not contain match", snippet)
	}
}
