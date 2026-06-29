package scanner

import (
	"fmt"
	"sort"
	"sync"
)

// registry holds the registered scanning modules, keyed by name.
//
// It is safe for concurrent use.
var registry = &Registry{
	modules: make(map[string]Module),
}

// Registry stores scanning modules by name.
type Registry struct {
	mu      sync.RWMutex
	modules map[string]Module
}

// Register adds a module to the global registry. It panics if a module
// with the same name is already registered — duplicate names indicate a
// programming error that should be caught at startup, not silently
// overwritten.
func Register(m Module) {
	registry.mu.Lock()
	defer registry.mu.Unlock()

	name := m.Name()
	if _, exists := registry.modules[name]; exists {
		panic(fmt.Sprintf("scanner: module %q already registered", name))
	}
	registry.modules[name] = m
}

// Get retrieves a module by name. It returns an error if no module with
// that name is registered.
func Get(name string) (Module, error) {
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	m, ok := registry.modules[name]
	if !ok {
		return nil, fmt.Errorf("scanner: module %q not found", name)
	}
	return m, nil
}

// List returns all registered modules sorted by name for deterministic
// iteration order.
func List() []Module {
	registry.mu.RLock()
	defer registry.mu.RUnlock()

	out := make([]Module, 0, len(registry.modules))
	for _, m := range registry.modules {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name() < out[j].Name()
	})
	return out
}
