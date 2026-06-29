// Package model defines the canonical data types that flow through the
// pqcscan pipeline. Every module emits Findings; no module returns
// ad-hoc JSON.
package model

import "time"

// Severity represents how critical a finding is.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// QuantumRisk captures the post-quantum readiness of an asset.
type QuantumRisk struct {
	Level       string `json:"level" yaml:"level"`               // e.g. "low", "medium", "high", "critical"
	Reason      string `json:"reason" yaml:"reason"`             // human-readable explanation
	Algorithm   string `json:"algorithm" yaml:"algorithm"`       // e.g. "RSA-2048", "ML-KEM-768"
	StandardRef string `json:"standard_ref" yaml:"standard_ref"` // e.g. "NIST SP 800-208"
}

// Asset describes the thing that was scanned (a host, file, dependency, etc.).
type Asset struct {
	Type     string            `json:"type" yaml:"type"`         // e.g. "host", "certificate", "dependency"
	Location string            `json:"location" yaml:"location"` // e.g. host:port, file path
	Metadata map[string]string `json:"metadata,omitempty" yaml:"metadata,omitempty"`
}

// Recommendation is a suggested remediation for a finding.
type Recommendation struct {
	Title       string `json:"title" yaml:"title"`
	Description string `json:"description" yaml:"description"`
	Action      string `json:"action" yaml:"action"` // e.g. "upgrade", "replace", "review"
}

// CBOMItem is a single entry in a CycloneDX Crypto-BOM.
type CBOMItem struct {
	Name        string   `json:"name" yaml:"name"`
	Version     string   `json:"version,omitempty" yaml:"version,omitempty"`
	Algorithm   string   `json:"algorithm" yaml:"algorithm"`
	Category    string   `json:"category" yaml:"category"` // e.g. "key-exchange", "signature", "hash"
	PQCReady    bool     `json:"pqc_ready" yaml:"pqc_ready"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	References  []string `json:"references,omitempty" yaml:"references,omitempty"`
}

// Finding is the atomic unit of output from any module.
type Finding struct {
	ID              string           `json:"id" yaml:"id"`
	Module          string           `json:"module" yaml:"module"` // module that produced it
	Asset           Asset            `json:"asset" yaml:"asset"`
	Severity        Severity         `json:"severity" yaml:"severity"`
	Title           string           `json:"title" yaml:"title"`
	Description     string           `json:"description" yaml:"description"`
	QuantumRisk     QuantumRisk      `json:"quantum_risk" yaml:"quantum_risk"`
	Recommendations []Recommendation `json:"recommendations,omitempty" yaml:"recommendations,omitempty"`
	DiscoveredAt    time.Time        `json:"discovered_at" yaml:"discovered_at"`
}

// ScanResult aggregates findings from one scan invocation.
type ScanResult struct {
	Target   string    `json:"target" yaml:"target"`
	Started  time.Time `json:"started" yaml:"started"`
	Finished time.Time `json:"finished" yaml:"finished"`
	Findings []Finding `json:"findings" yaml:"findings"`
}
