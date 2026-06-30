package assess

// Question represents a single question in the QRAMM (Quantum Risk Assessment
// Maturity Model) questionnaire. The questionnaire covers four dimensions:
// governance, tooling, people, and roadmap.
type Question struct {
	ID       string // e.g. "GOV-1", "TOOL-2"
	Text     string
	Category string // "governance", "tooling", "people", "roadmap"
	Answer   string // populated by the assessor
}

// DefaultQRAMMQuestions returns the standard set of QRAMM questionnaire items.
// These questions are designed to be answered by a human assessor and cover
// the four QRAMM dimensions.
func DefaultQRAMMQuestions() []Question {
	return []Question{
		// Governance
		{ID: "GOV-1", Text: "Does your organization have a documented PQC migration policy?", Category: "governance"},
		{ID: "GOV-2", Text: "Is there executive sponsorship for PQC migration?", Category: "governance"},
		{ID: "GOV-3", Text: "Are PQC requirements included in procurement standards?", Category: "governance"},
		{ID: "GOV-4", Text: "Is there a process for tracking cryptographic inventory across the organization?", Category: "governance"},
		{ID: "GOV-5", Text: "Are there defined timelines for PQC algorithm adoption?", Category: "governance"},

		// Tooling
		{ID: "TOOL-1", Text: "Can your current tools detect classical-only cryptographic algorithms?", Category: "tooling"},
		{ID: "TOOL-2", Text: "Do your TLS implementations support hybrid key exchange?", Category: "tooling"},
		{ID: "TOOL-3", Text: "Are your HSMs and key management systems PQC-ready?", Category: "tooling"},
		{ID: "TOOL-4", Text: "Do your CI/CD pipelines validate PQC compliance?", Category: "tooling"},
		{ID: "TOOL-5", Text: "Is there automated scanning for quantum-vulnerable dependencies?", Category: "tooling"},

		// People
		{ID: "PEO-1", Text: "Has your security team received PQC training?", Category: "people"},
		{ID: "PEO-2", Text: "Are there designated PQC champions in each engineering team?", Category: "people"},
		{ID: "PEO-3", Text: "Is PQC awareness part of developer onboarding?", Category: "people"},
		{ID: "PEO-4", Text: "Does your incident response plan include quantum-relevant scenarios?", Category: "people"},
		{ID: "PEO-5", Text: "Are there regular tabletop exercises for cryptographic migration?", Category: "people"},

		// Roadmap
		{ID: "RDMP-1", Text: "Do you have a prioritized inventory of quantum-vulnerable assets?", Category: "roadmap"},
		{ID: "RDMP-2", Text: "Is there a phased migration plan with clear milestones?", Category: "roadmap"},
		{ID: "RDMP-3", Text: "Have you identified cryptographic agility requirements for each system?", Category: "roadmap"},
		{ID: "RDMP-4", Text: "Are PQC migration timelines aligned with industry recommendations (e.g. CNSA 2.0)?", Category: "roadmap"},
		{ID: "RDMP-5", Text: "Is there a rollback plan for PQC migrations that encounter issues?", Category: "roadmap"},
	}
}

// QRAMMCategory returns the list of QRAMM dimension categories.
func QRAMMCategory() []string {
	return []string{"governance", "tooling", "people", "roadmap"}
}

// QuestionsByCategory filters the default questions by category.
func QuestionsByCategory(category string) []Question {
	var out []Question
	for _, q := range DefaultQRAMMQuestions() {
		if q.Category == category {
			out = append(out, q)
		}
	}
	return out
}
