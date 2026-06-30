// Package assess converts a ScanResult into a quantum-readiness Assessment
// with maturity scores, dimension breakdowns, and compliance mappings.
package assess

import (
	"strings"
	"time"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

// Scoring weights: each finding severity contributes its weight to the total
// penalty. The final score is computed as:
//
//	score = maxScore * (1 - totalPenalty / maxPossiblePenalty)
//
// where maxPossiblePenalty is the penalty if every finding were critical.
// This normalises the score so it scales gracefully with project size.
//
// Unknown-severity findings receive a reduced penalty because they represent
// assets whose PQC posture is unconfirmed rather than confirmed-classical.
const (
	criticalWeight = 10
	highWeight     = 5
	mediumWeight   = 2
	lowWeight      = 1
	unknownWeight  = 0.5
	infoWeight     = 0

	maxScore = 100
	minScore = 0
)

// Assess produces an Assessment from a ScanResult. It computes an overall
// quantum readiness score (0-100), risk level, dimension scores, and
// compliance mapping.
func Assess(result model.ScanResult) model.Assessment {
	counts := countBySeverity(result.Findings)
	score := computeScore(counts)
	risk := computeOverallRisk(counts)
	dimensions := computeDimensions(result)
	compliance := computeCompliance(result.Findings)
	recommendations := collectRecommendations(result.Findings)

	return model.Assessment{
		Result: model.AssessmentResult{
			Target:     result.Target,
			Started:    result.Started,
			Finished:   result.Finished,
			ModulesRun: result.ModulesRun,
		},
		OverallRisk:     risk,
		Score:           score,
		Dimensions:      dimensions,
		Compliance:      compliance,
		Recommendations: recommendations,
		Findings:        result.Findings,
		GeneratedAt:     time.Now().UTC(),
	}
}

// severityCount holds the count of findings per severity level and a separate
// count for findings whose quantum risk level is "unknown" (unconfirmed PQC
// posture). Unknown findings receive a reduced score penalty.
type severityCount struct {
	Critical int
	High     int
	Medium   int
	Low      int
	Info     int
	Unknown  int
}

// countBySeverity counts findings by their severity level. Findings with
// quantum_risk.level == "unknown" are counted separately in the Unknown field
// regardless of their severity, so the scoring function can apply a reduced
// penalty.
func countBySeverity(findings []model.Finding) severityCount {
	var c severityCount
	for _, f := range findings {
		if f.QuantumRisk.Level == "unknown" {
			c.Unknown++
			continue
		}
		switch f.Severity {
		case model.SeverityCritical:
			c.Critical++
		case model.SeverityHigh:
			c.High++
		case model.SeverityMedium:
			c.Medium++
		case model.SeverityLow:
			c.Low++
		case model.SeverityInfo:
			c.Info++
		}
	}
	return c
}

// computeScore returns the quantum readiness score (0-100) based on severity
// counts. It uses a normalised weighted-penalty model that scales gracefully
// with project size:
//
//	totalPenalty = Σ (count[severity] × weight[severity])
//	maxPenalty   = totalFindings × criticalWeight
//	score        = maxScore × (1 - totalPenalty / maxPenalty)
//
// This ensures the score is always in [0, 100] regardless of how many
// findings exist, and that a mix of severities produces a proportional
// result rather than clamping to 0 for large projects.
func computeScore(c severityCount) int {
	totalFindings := c.Critical + c.High + c.Medium + c.Low + c.Info + c.Unknown
	if totalFindings == 0 {
		return maxScore
	}

	totalPenalty := float64(c.Critical)*criticalWeight +
		float64(c.High)*highWeight +
		float64(c.Medium)*mediumWeight +
		float64(c.Low)*lowWeight +
		float64(c.Info)*infoWeight +
		float64(c.Unknown)*unknownWeight

	maxPenalty := float64(totalFindings) * criticalWeight
	ratio := 1.0 - totalPenalty/maxPenalty
	if ratio < 0 {
		ratio = 0
	}
	score := int(ratio * float64(maxScore))

	if score < minScore {
		return minScore
	}
	if score > maxScore {
		return maxScore
	}
	return score
}

// computeOverallRisk returns the overall risk level based on severity counts.
// Unknown-severity findings do not elevate risk because their PQC posture is
// unconfirmed.
func computeOverallRisk(c severityCount) string {
	switch {
	case c.Critical > 0:
		return "critical"
	case c.High > 5:
		return "critical"
	case c.High > 0:
		return "high"
	case c.Medium > 10:
		return "high"
	case c.Medium > 0:
		return "medium"
	case c.Low > 0:
		return "low"
	default:
		return "low"
	}
}

// computeDimensions produces dimension scores adapted from the Quantum Risk
// Assessment Maturity Model (QRAMM). The four dimensions are governance,
// tooling, people, and roadmap.
func computeDimensions(result model.ScanResult) map[string]model.DimensionScore {
	dims := make(map[string]model.DimensionScore)

	dims["governance"] = dimensionGovernance(result)
	dims["tooling"] = dimensionTooling(result)
	dims["people"] = dimensionPeople()
	dims["roadmap"] = dimensionRoadmap(result)

	return dims
}

// dimensionGovernance scores the governance dimension (0-25). It is based on
// whether the scan found policy compliance issues or configuration findings.
func dimensionGovernance(result model.ScanResult) model.DimensionScore {
	const maxGovernance = 25
	score := maxGovernance

	for _, f := range result.Findings {
		switch f.Severity {
		case model.SeverityCritical, model.SeverityHigh:
			if isPolicyRelated(f) {
				score -= 5
			}
		case model.SeverityMedium:
			if isPolicyRelated(f) {
				score -= 2
			}
		}
	}

	if score < 0 {
		score = 0
	}

	return model.DimensionScore{
		Name:        "Governance",
		Score:       score,
		MaxScore:    maxGovernance,
		Description: "Measures policy compliance and governance maturity for PQC migration.",
	}
}

// dimensionTooling scores the tooling dimension (0-25). Higher PQC coverage
// in findings means better tooling.
func dimensionTooling(result model.ScanResult) model.DimensionScore {
	const maxTooling = 25
	if len(result.Findings) == 0 {
		return model.DimensionScore{
			Name:        "Tooling",
			Score:       maxTooling,
			MaxScore:    maxTooling,
			Description: "Measures PQC tooling coverage. No findings implies full PQC coverage.",
		}
	}

	// Count findings that indicate classical-only or unknown crypto
	var classicalCount int
	for _, f := range result.Findings {
		if f.QuantumRisk.Level == "critical" || f.QuantumRisk.Level == "high" {
			classicalCount++
		}
	}

	// Ratio of PQC-ready assets
	pqcRatio := 1.0 - float64(classicalCount)/float64(len(result.Findings))
	score := int(pqcRatio * float64(maxTooling))

	if score < 0 {
		score = 0
	}

	return model.DimensionScore{
		Name:        "Tooling",
		Score:       score,
		MaxScore:    maxTooling,
		Description: "Measures PQC tooling coverage based on cryptographic asset analysis.",
	}
}

// dimensionPeople scores the people dimension (0-25). Since automated scanning
// cannot assess team readiness, this is a placeholder that requires manual
// assessment.
func dimensionPeople() model.DimensionScore {
	return model.DimensionScore{
		Name:        "People",
		Score:       0,
		MaxScore:    25,
		Description: "Requires manual assessment. Measures team readiness and PQC expertise.",
	}
}

// dimensionRoadmap scores the roadmap dimension (0-25). It is based on whether
// findings indicate active migration to PQC algorithms.
func dimensionRoadmap(result model.ScanResult) model.DimensionScore {
	const maxRoadmap = 25
	score := maxRoadmap

	// Look for findings about classical-only algorithms that haven't been
	// migrated. Each such finding reduces the roadmap score.
	for _, f := range result.Findings {
		if f.QuantumRisk.Level == "critical" || f.QuantumRisk.Level == "high" {
			score -= 2
		}
	}

	if score < 0 {
		score = 0
	}

	return model.DimensionScore{
		Name:        "Roadmap",
		Score:       score,
		MaxScore:    maxRoadmap,
		Description: "Measures migration roadmap maturity based on remaining classical-only assets.",
	}
}

// isPolicyRelated returns true if a finding is related to policy or governance
// concerns (e.g. configuration findings, compliance gaps).
func isPolicyRelated(f model.Finding) bool {
	// Findings from config files or with governance-related categories
	if f.Asset.Type == "config" {
		return true
	}
	// Findings with standard references suggest policy compliance gaps
	if f.QuantumRisk.StandardRef != "" {
		return true
	}
	return false
}

// computeCompliance maps findings to compliance status against key post-quantum
// standards.
func computeCompliance(findings []model.Finding) map[string]model.ComplianceStatus {
	standards := []string{
		"NIST SP 800-208",
		"FIPS 203",
		"FIPS 204",
		"FIPS 205",
		"CNSA 2.0",
	}

	out := make(map[string]model.ComplianceStatus, len(standards))

	for _, std := range standards {
		status := model.ComplianceStatus{
			Standard:  std,
			Compliant: true,
		}

		for _, f := range findings {
			if !isRelevantToStandard(f, std) {
				continue
			}
			// Only high/critical findings create compliance gaps
			if f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh {
				status.Compliant = false
				gap := f.Title
				if f.QuantumRisk.Algorithm != "" {
					gap = f.QuantumRisk.Algorithm + ": " + f.Title
				}
				status.Gaps = append(status.Gaps, gap)
			}
		}

		out[std] = status
	}

	return out
}

// isRelevantToStandard reports whether a finding is relevant to the specified
// standard. It uses heuristics based on the standard reference and algorithm
// category.
func isRelevantToStandard(f model.Finding, std string) bool {
	// Direct reference in the finding
	if f.QuantumRisk.StandardRef == std {
		return true
	}

	algo := strings.ToUpper(f.QuantumRisk.Algorithm)

	switch std {
	case "NIST SP 800-208":
		// TLS/SSH/KEX related
		return f.Asset.Type == "host" || f.Asset.Type == "certificate" ||
			strings.Contains(algo, "RSA") || strings.Contains(algo, "ECDH") ||
			strings.Contains(algo, "ECDSA")
	case "FIPS 203":
		// ML-KEM (key encapsulation)
		return strings.Contains(algo, "RSA") || strings.Contains(algo, "ECDH") ||
			strings.Contains(algo, "DH") || strings.Contains(algo, "KEM")
	case "FIPS 204":
		// ML-DSA (digital signatures)
		return strings.Contains(algo, "RSA") || strings.Contains(algo, "ECDSA") ||
			strings.Contains(algo, "DSA") || strings.Contains(algo, "SIGNATURE")
	case "FIPS 205":
		// SLH-DSA (stateless hash-based signatures)
		return strings.Contains(algo, "RSA") || strings.Contains(algo, "ECDSA")
	case "CNSA 2.0":
		// CNSA 2.0 covers all PQC migration
		return f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh
	}

	return false
}

// collectRecommendations gathers unique recommendations from all findings,
// deduplicating by title.
func collectRecommendations(findings []model.Finding) []model.Recommendation {
	seen := make(map[string]struct{})
	var out []model.Recommendation

	for _, f := range findings {
		for _, r := range f.Recommendations {
			if _, ok := seen[r.Title]; ok {
				continue
			}
			seen[r.Title] = struct{}{}
			out = append(out, r)
		}
	}

	return out
}
