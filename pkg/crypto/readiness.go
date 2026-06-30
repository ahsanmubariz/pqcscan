package crypto

import (
	"fmt"

	"github.com/pqc-assessment/pqcscan/pkg/model"
)

// ToSeverity maps PQC readiness to a finding severity.
func ToSeverity(r PQCReadiness) model.Severity {
	switch r {
	case PQCNative:
		return model.SeverityInfo
	case Hybrid:
		return model.SeverityLow
	case ClassicalOnly:
		return model.SeverityHigh
	default:
		return model.SeverityMedium
	}
}

// ToRiskLevel maps PQC readiness to a quantum risk level string.
func ToRiskLevel(r PQCReadiness) string {
	switch r {
	case PQCNative:
		return "low"
	case Hybrid:
		return "medium"
	case ClassicalOnly:
		return "high"
	default:
		return "unknown"
	}
}

// ToRecommendations returns appropriate recommendations based on PQC readiness level.
func ToRecommendations(r PQCReadiness, name string) []model.Recommendation {
	switch r {
	case ClassicalOnly:
		return []model.Recommendation{
			{
				Title:       "Plan migration to PQC-enabled alternative",
				Description: fmt.Sprintf("%s uses classical-only cryptography. Identify a PQC-ready alternative or enable hybrid mode if available.", name),
				Action:      "upgrade",
			},
		}
	case Hybrid:
		return []model.Recommendation{
			{
				Title:       "Enable or verify hybrid PQC mode",
				Description: fmt.Sprintf("%s supports hybrid PQC. Ensure the library is configured to use hybrid key exchange or signatures.", name),
				Action:      "upgrade",
			},
		}
	case PQCNative:
		return []model.Recommendation{
			{
				Title:       "Verify PQC algorithm configuration",
				Description: fmt.Sprintf("%s provides native PQC algorithms. Verify that the strongest available PQC algorithms are in use.", name),
				Action:      "review",
			},
		}
	default:
		return []model.Recommendation{
			{
				Title:       "Review dependency manually",
				Description: fmt.Sprintf("Check whether %s uses classical or post-quantum cryptographic algorithms.", name),
				Action:      "review",
			},
		}
	}
}
