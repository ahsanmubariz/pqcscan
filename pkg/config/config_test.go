package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".pqcscan.yaml")

	yamlContent := `
modules:
  fs:
    enabled: true
    policy:
      extensions: ".pem,.crt,.key"
  tls:
    enabled: false
  source:
    enabled: true
`
	if err := os.WriteFile(path, []byte(yamlContent), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}

	if !cfg.IsEnabled("fs") {
		t.Error("fs module should be enabled")
	}
	if cfg.IsEnabled("tls") {
		t.Error("tls module should be disabled")
	}
	// source is present and enabled: true
	if !cfg.IsEnabled("source") {
		t.Error("source module should be enabled")
	}
	// unknown module defaults to enabled (opt-out semantics)
	if !cfg.IsEnabled("binary") {
		t.Error("unknown module should default to enabled")
	}

	fsCfg := cfg.ModuleConfig("fs")
	if fsCfg.Policy["extensions"] != ".pem,.crt,.key" {
		t.Errorf("fs policy extensions = %q, want %q", fsCfg.Policy["extensions"], ".pem,.crt,.key")
	}
}

func TestLoadConfigNotFound(t *testing.T) {
	_, err := Load("/nonexistent/path/.pqcscan.yaml")
	if err == nil {
		t.Error("expected error for missing config file, got nil")
	}
}
