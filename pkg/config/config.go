// Package config loads and validates the pqcscan YAML configuration.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Module holds per-module configuration: whether it is enabled and an
// opaque key-value policy block that the module interprets for itself.
type Module struct {
	Enabled bool              `json:"enabled" yaml:"enabled"`
	Policy  map[string]string `json:"policy,omitempty" yaml:"policy,omitempty"`
}

// Config is the top-level pqcscan configuration.
type Config struct {
	// Modules maps module name to its configuration.
	Modules map[string]Module `json:"modules,omitempty" yaml:"modules,omitempty"`
}

// Load reads and parses a YAML config file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	return &cfg, nil
}

// IsEnabled reports whether the named module is enabled. A module is
// considered enabled when it is absent from the config (opt-out semantics)
// or explicitly set to enabled: true.
func (c *Config) IsEnabled(name string) bool {
	m, ok := c.Modules[name]
	if !ok {
		return true
	}
	return m.Enabled
}

// ModuleConfig returns the Module config for the given name. If the module
// is not explicitly configured, it returns a Module with Enabled: true
// (opt-out semantics consistent with IsEnabled).
func (c *Config) ModuleConfig(name string) Module {
	m, ok := c.Modules[name]
	if !ok {
		return Module{Enabled: true}
	}
	return m
}
