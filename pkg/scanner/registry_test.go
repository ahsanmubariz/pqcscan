package scanner

import (
	"context"
	"testing"

	"github.com/pqc-assessment/pqcscan/pkg/config"
	"github.com/pqc-assessment/pqcscan/pkg/model"
	"github.com/pqc-assessment/pqcscan/pkg/target"
)

// fakeModule is a minimal Module implementation for tests.
type fakeModule struct {
	name  string
	kinds []target.Kind
}

func (f *fakeModule) Name() string               { return f.name }
func (f *fakeModule) TargetKinds() []target.Kind { return f.kinds }
func (f *fakeModule) Scan(context.Context, config.Module, target.Target) ([]model.Finding, error) {
	return nil, nil
}

// resetRegistry clears the global registry so each test starts from a
// clean slate. Without this, a test that registers a module (or recovers
// from a panic after a successful first Register) leaves entries behind
// that break Len-dependent assertions in other tests.
func resetRegistry() {
	registry.mu.Lock()
	defer registry.mu.Unlock()
	registry.modules = make(map[string]Module)
}

func TestRegisterAndGet(t *testing.T) {
	t.Cleanup(resetRegistry)

	m := &fakeModule{name: "testmod", kinds: []target.Kind{target.Filesystem}}
	Register(m)

	got, err := Get("testmod")
	if err != nil {
		t.Fatalf("Get returned error: %v", err)
	}
	if got.Name() != "testmod" {
		t.Errorf("got name %q, want %q", got.Name(), "testmod")
	}

	listed := List()
	if len(listed) != 1 {
		t.Errorf("List returned %d modules, want 1", len(listed))
	}
}

func TestRegisterDuplicatePanics(t *testing.T) {
	t.Cleanup(resetRegistry)

	defer func() {
		if r := recover(); r == nil {
			t.Error("expected panic on duplicate registration, got none")
		}
	}()
	Register(&fakeModule{name: "dupmod"})
	Register(&fakeModule{name: "dupmod"})
}

func TestGetNotFound(t *testing.T) {
	t.Cleanup(resetRegistry)

	_, err := Get("nonexistent")
	if err == nil {
		t.Error("expected error for unregistered module, got nil")
	}
}
