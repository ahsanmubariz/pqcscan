package assess

import (
	"fmt"
	"testing"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

// scenarioCritical returns a ScanResult with a single critical finding.
func scenarioCritical() model.ScanResult {
	return model.ScanResult{
		Target:   "example.com:443",
		Started:  time.Now().UTC().Add(-5 * time.Minute),
		Finished: time.Now().UTC(),
		Findings: []model.Finding{
			{
				ID:           "tls:1",
				Module:       "tls",
				Severity:     model.SeverityCritical,
				Title:        "RSA-2048 key exchange vulnerable to quantum attacks",
				Asset:        model.Asset{Type: "host", Location: "example.com:443"},
				QuantumRisk:  model.QuantumRisk{Level: "critical", Algorithm: "RSA-2048", StandardRef: "NIST SP 800-208"},
				DiscoveredAt: time.Now().UTC(),
			},
		},
		ModulesRun: []string{"tls"},
	}
}

// scenarioManyHigh returns a ScanResult with more than 5 high findings.
func scenarioManyHigh() model.ScanResult {
	findings := make([]model.Finding, 7)
	for i := range findings {
		findings[i] = model.Finding{
			ID:           fmt.Sprintf("fs:%d", i),
			Module:       "fs",
			Severity:     model.SeverityHigh,
			Title:        "ECDSA certificate vulnerable to quantum attacks",
			Asset:        model.Asset{Type: "certificate", Location: fmt.Sprintf("/certs/cert%d.pem", i)},
			QuantumRisk:  model.QuantumRisk{Level: "high", Algorithm: "ECDSA-P-256"},
			DiscoveredAt: time.Now().UTC(),
		}
	}
	return model.ScanResult{
		Target:     "/certs",
		Started:    time.Now().UTC().Add(-2 * time.Minute),
		Finished:   time.Now().UTC(),
		Findings:   findings,
		ModulesRun: []string{"fs"},
	}
}

// scenarioClean returns a ScanResult with only info findings (clean state).
func scenarioClean() model.ScanResult {
	return model.ScanResult{
		Target:   "clean.example.com:443",
		Started:  time.Now().UTC().Add(-1 * time.Minute),
		Finished: time.Now().UTC(),
		Findings: []model.Finding{
			{
				ID:           "tls:info:1",
				Module:       "tls",
				Severity:     model.SeverityInfo,
				Title:        "TLS 1.3 connection established with hybrid key exchange",
				Asset:        model.Asset{Type: "host", Location: "clean.example.com:443"},
				QuantumRisk:  model.QuantumRisk{Level: "low", Algorithm: "ML-KEM-768"},
				DiscoveredAt: time.Now().UTC(),
			},
		},
		ModulesRun: []string{"tls"},
	}
}

// scenarioMixed returns a ScanResult with findings across multiple severities.
func scenarioMixed() model.ScanResult {
	return model.ScanResult{
		Target:   "mixed.example.com",
		Started:  time.Now().UTC().Add(-3 * time.Minute),
		Finished: time.Now().UTC(),
		Findings: []model.Finding{
			{
				ID:           "tls:1",
				Module:       "tls",
				Severity:     model.SeverityHigh,
				Title:        "RSA-2048 certificate still in use",
				Asset:        model.Asset{Type: "certificate", Location: "mixed.example.com:443"},
				QuantumRisk:  model.QuantumRisk{Level: "high", Algorithm: "RSA-2048", StandardRef: "FIPS 204"},
				DiscoveredAt: time.Now().UTC(),
			},
			{
				ID:           "source:1",
				Module:       "source",
				Severity:     model.SeverityMedium,
				Title:        "Hard-coded RSA key in source",
				Asset:        model.Asset{Type: "source", Location: "main.go"},
				QuantumRisk:  model.QuantumRisk{Level: "medium", Algorithm: "RSA-2048"},
				DiscoveredAt: time.Now().UTC(),
			},
			{
				ID:           "fs:1",
				Module:       "fs",
				Severity:     model.SeverityInfo,
				Title:        "Configuration file with crypto references",
				Asset:        model.Asset{Type: "config", Location: "/app/config.yaml"},
				QuantumRisk:  model.QuantumRisk{Level: "unknown"},
				DiscoveredAt: time.Now().UTC(),
			},
		},
		ModulesRun: []string{"tls", "source", "fs"},
	}
}

// scenarioEmpty returns a ScanResult with no findings.
func scenarioEmpty() model.ScanResult {
	return model.ScanResult{
		Target:     "empty.example.com:443",
		Started:    time.Now().UTC().Add(-1 * time.Second),
		Finished:   time.Now().UTC(),
		Findings:   nil,
		ModulesRun: []string{"tls"},
	}
}

func TestAssessCriticalFinding(t *testing.T) {
	result := scenarioCritical()
	a := Assess(result)

	// Single critical finding: penalty = 10, max = 10, ratio = 0 → score 0
	if a.Score != 0 {
		t.Errorf("expected score 0 for single critical finding, got %d", a.Score)
	}
	if a.OverallRisk != "critical" {
		t.Errorf("expected overall risk 'critical', got %q", a.OverallRisk)
	}
}

func TestAssessManyHighFindings(t *testing.T) {
	result := scenarioManyHigh()
	a := Assess(result)

	// 7 high findings: penalty = 35, max = 70, ratio = 0.5 → score 50
	if a.Score != 50 {
		t.Errorf("expected score 50 (50%% of 100), got %d", a.Score)
	}
	// More than 5 high findings should produce "critical" risk
	if a.OverallRisk != "critical" {
		t.Errorf("expected overall risk 'critical' for >5 high findings, got %q", a.OverallRisk)
	}
}

func TestAssessCleanResult(t *testing.T) {
	result := scenarioClean()
	a := Assess(result)

	if a.Score != 100 {
		t.Errorf("expected score 100 for clean result, got %d", a.Score)
	}
	if a.OverallRisk != "low" {
		t.Errorf("expected overall risk 'low', got %q", a.OverallRisk)
	}
}

func TestAssessEmptyResult(t *testing.T) {
	result := scenarioEmpty()
	a := Assess(result)

	if a.Score != 100 {
		t.Errorf("expected score 100 for empty result, got %d", a.Score)
	}
	if a.OverallRisk != "low" {
		t.Errorf("expected overall risk 'low', got %q", a.OverallRisk)
	}
}

func TestAssessQRAMMScore(t *testing.T) {
	result := scenarioMixed()
	a := Assess(result)

	// All four dimensions must be present
	expectedDims := []string{"governance", "tooling", "people", "roadmap"}
	for _, dim := range expectedDims {
		ds, ok := a.Dimensions[dim]
		if !ok {
			t.Errorf("missing dimension %q", dim)
			continue
		}
		if ds.MaxScore <= 0 {
			t.Errorf("dimension %q has invalid MaxScore %d", dim, ds.MaxScore)
		}
		if ds.Score < 0 || ds.Score > ds.MaxScore {
			t.Errorf("dimension %q score %d out of range [0, %d]", dim, ds.Score, ds.MaxScore)
		}
	}

	// People dimension should always be 0 (placeholder)
	if a.Dimensions["people"].Score != 0 {
		t.Errorf("people dimension should be 0 (placeholder), got %d", a.Dimensions["people"].Score)
	}

	// Tooling: mixed findings with some high quantum risk means less than max
	if a.Dimensions["tooling"].Score >= a.Dimensions["tooling"].MaxScore {
		t.Errorf("tooling score should be less than max for mixed findings, got %d/%d",
			a.Dimensions["tooling"].Score, a.Dimensions["tooling"].MaxScore)
	}
}

func TestComplianceMapping(t *testing.T) {
	result := scenarioCritical()
	a := Assess(result)

	// The critical finding references NIST SP 800-208
	if cs, ok := a.Compliance["NIST SP 800-208"]; ok {
		if cs.Compliant {
			t.Error("expected NIST SP 800-208 to be non-compliant with critical findings")
		}
		if len(cs.Gaps) == 0 {
			t.Error("expected compliance gaps for NIST SP 800-208")
		}
	} else {
		t.Error("missing NIST SP 800-208 compliance status")
	}

	// All five standards should be present
	for _, std := range []string{"NIST SP 800-208", "FIPS 203", "FIPS 204", "FIPS 205", "CNSA 2.0"} {
		if _, ok := a.Compliance[std]; !ok {
			t.Errorf("missing compliance status for %q", std)
		}
	}
}

func TestComplianceCleanIsCompliant(t *testing.T) {
	result := scenarioClean()
	a := Assess(result)

	for std, cs := range a.Compliance {
		if !cs.Compliant {
			t.Errorf("expected %q to be compliant with only info findings, but got gaps: %v", std, cs.Gaps)
		}
	}
}

func TestCollectRecommendations(t *testing.T) {
	result := model.ScanResult{
		Target:   "test",
		Started:  time.Now().UTC(),
		Finished: time.Now().UTC(),
		Findings: []model.Finding{
			{
				ID:       "f1",
				Severity: model.SeverityHigh,
				Title:    "finding 1",
				Recommendations: []model.Recommendation{
					{Title: "Migrate to ML-KEM", Description: "Replace RSA with ML-KEM", Action: "upgrade"},
					{Title: "Common rec", Description: "Shared", Action: "review"},
				},
				DiscoveredAt: time.Now().UTC(),
			},
			{
				ID:       "f2",
				Severity: model.SeverityMedium,
				Title:    "finding 2",
				Recommendations: []model.Recommendation{
					{Title: "Common rec", Description: "Shared", Action: "review"},
					{Title: "Update deps", Description: "Update crypto deps", Action: "upgrade"},
				},
				DiscoveredAt: time.Now().UTC(),
			},
		},
	}

	recs := collectRecommendations(result.Findings)
	if len(recs) != 3 {
		t.Errorf("expected 3 unique recommendations, got %d", len(recs))
	}

	// Verify deduplication
	titles := make(map[string]int)
	for _, r := range recs {
		titles[r.Title]++
	}
	for title, count := range titles {
		if count > 1 {
			t.Errorf("recommendation %q appeared %d times, expected 1", title, count)
		}
	}
}

func TestComputeScore(t *testing.T) {
	tests := []struct {
		name   string
		counts severityCount
		want   int
	}{
		{"no findings", severityCount{}, 100},
		{"one critical", severityCount{Critical: 1}, 0},
		{"one high", severityCount{High: 1}, 50},
		{"one medium", severityCount{Medium: 1}, 80},
		{"one low", severityCount{Low: 1}, 90},
		{"one info", severityCount{Info: 1}, 100},
		{"floor at zero", severityCount{Critical: 7}, 0},
		{"mixed", severityCount{Critical: 1, High: 2, Medium: 1, Low: 3}, 64},
		{"all unknown", severityCount{Unknown: 10}, 95},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeScore(tt.counts)
			if got != tt.want {
				t.Errorf("computeScore(%+v) = %d, want %d", tt.counts, got, tt.want)
			}
		})
	}
}

func TestComputeOverallRisk(t *testing.T) {
	tests := []struct {
		name   string
		counts severityCount
		want   string
	}{
		{"no findings", severityCount{}, "low"},
		{"one critical", severityCount{Critical: 1}, "critical"},
		{"six high", severityCount{High: 6}, "critical"},
		{"one high", severityCount{High: 1}, "high"},
		{"four medium", severityCount{Medium: 4}, "medium"},
		{"twelve medium", severityCount{Medium: 12}, "high"},
		{"one medium", severityCount{Medium: 1}, "medium"},
		{"one low", severityCount{Low: 1}, "low"},
		{"only info", severityCount{Info: 5}, "low"},
		{"only unknown", severityCount{Unknown: 10}, "low"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeOverallRisk(tt.counts)
			if got != tt.want {
				t.Errorf("computeOverallRisk(%+v) = %q, want %q", tt.counts, got, tt.want)
			}
		})
	}
}

func TestQRAMMQuestions(t *testing.T) {
	questions := DefaultQRAMMQuestions()
	if len(questions) != 20 {
		t.Errorf("expected 20 default questions, got %d", len(questions))
	}

	// Each category should have 5 questions
	for _, cat := range QRAMMCategory() {
		qs := QuestionsByCategory(cat)
		if len(qs) != 5 {
			t.Errorf("expected 5 questions for category %q, got %d", cat, len(qs))
		}
	}
}

func TestAssessmentGeneratedAt(t *testing.T) {
	result := scenarioEmpty()
	before := time.Now().UTC()
	a := Assess(result)
	after := time.Now().UTC()

	if a.GeneratedAt.Before(before) || a.GeneratedAt.After(after) {
		t.Errorf("GeneratedAt %v not between %v and %v", a.GeneratedAt, before, after)
	}
}

func TestAssessmentResultPopulated(t *testing.T) {
	result := scenarioMixed()
	a := Assess(result)

	if a.Result.Target != result.Target {
		t.Errorf("result target = %q, want %q", a.Result.Target, result.Target)
	}
	if len(a.Result.ModulesRun) != len(result.ModulesRun) {
		t.Errorf("result modules_run length = %d, want %d", len(a.Result.ModulesRun), len(result.ModulesRun))
	}
}
