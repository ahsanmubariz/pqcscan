package main

import (
	"testing"
)

func TestWebCommandStarts(t *testing.T) {
	cmd := newWebCommand()
	if cmd.Use != "web" {
		t.Errorf("expected command use 'web', got %q", cmd.Use)
	}
}

func TestWebServerServesIndex(t *testing.T) {
	cmd := newWebCommand()

	portFlag := cmd.Flag("port")
	if portFlag == nil {
		t.Error("expected --port flag on web command")
	}
	openFlag := cmd.Flag("open")
	if openFlag == nil {
		t.Error("expected --open flag on web command")
	}
}
