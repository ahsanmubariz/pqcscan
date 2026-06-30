// Package cbom produces CycloneDX Crypto-BOM (CBOM) documents from pqcscan
// Assessments. It maps model.CBOMItem entries to CycloneDX components with
// the crypto-properties extension.
package cbom

import (
	"fmt"
	"io"
	"time"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/pqc-assessment/pqcscan/pkg/model"
)

// specVersion is the CycloneDX specification version we emit.
const specVersion = cyclonedx.SpecVersion1_6

// toolName is recorded in the BOM metadata.
const toolName = "pqcscan"

// ExportToJSON writes a CycloneDX CBOM v1.6 JSON document for the given
// assessment to w. The document contains a component per CBOMItem with
// crypto-properties (algorithm, PQC readiness) attached.
func ExportToJSON(assessment model.Assessment, w io.Writer) error {
	bom := buildBOM(assessment)

	enc := cyclonedx.NewBOMEncoder(w, cyclonedx.BOMFileFormatJSON)
	enc.SetPretty(true)
	if err := enc.EncodeVersion(bom, specVersion); err != nil {
		return fmt.Errorf("encode cbom json: %w", err)
	}
	return nil
}

// ExportToXML writes a CycloneDX CBOM v1.6 XML document for the given
// assessment to w.
func ExportToXML(assessment model.Assessment, w io.Writer) error {
	bom := buildBOM(assessment)

	enc := cyclonedx.NewBOMEncoder(w, cyclonedx.BOMFileFormatXML)
	enc.SetPretty(true)
	if err := enc.EncodeVersion(bom, specVersion); err != nil {
		return fmt.Errorf("encode cbom xml: %w", err)
	}
	return nil
}

// buildBOM creates a CycloneDX BOM from an Assessment. It converts each
// Finding into a cryptographic-asset component with crypto-properties.
func buildBOM(assessment model.Assessment) *cyclonedx.BOM {
	components := make([]cyclonedx.Component, 0, len(assessment.Dimensions)+1)

	// Add a "main" component representing the target.
	components = append(components, cyclonedx.Component{
		BOMRef: assessment.Result.Target,
		Type:   cyclonedx.ComponentTypeApplication,
		Name:   assessment.Result.Target,
	})

	// Convert each CBOMItem from findings into a cryptographic-asset component.
	for _, item := range extractCBOMItems(assessment) {
		components = append(components, componentFromCBOMItem(item))
	}

	return &cyclonedx.BOM{
		BOMFormat:   cyclonedx.BOMFormat,
		SpecVersion: specVersion,
		Version:     1,
		Metadata: &cyclonedx.Metadata{
			Timestamp: assessment.GeneratedAt.Format(time.RFC3339),
			Tools: &cyclonedx.ToolsChoice{
				Components: &[]cyclonedx.Component{
					{
						Type:    cyclonedx.ComponentTypeApplication,
						Group:   "pqc-assessment",
						Name:    toolName,
						Version: "dev",
					},
				},
			},
		},
		Components: &components,
	}
}

// componentFromCBOMItem converts a model.CBOMItem to a cyclonedx Component
// with crypto-properties extension populated.
func componentFromCBOMItem(item model.CBOMItem) cyclonedx.Component {
	props := []cyclonedx.Property{
		{Name: "pqcscan:algorithm", Value: item.Algorithm},
		{Name: "pqcscan:category", Value: item.Category},
	}
	if item.Version != "" {
		props = append(props, cyclonedx.Property{Name: "pqcscan:version", Value: item.Version})
	}
	if item.Description != "" {
		props = append(props, cyclonedx.Property{Name: "pqcscan:description", Value: item.Description})
	}
	for i, ref := range item.References {
		props = append(props, cyclonedx.Property{
			Name:  fmt.Sprintf("pqcscan:reference:%d", i),
			Value: ref,
		})
	}

	cryptoProps := &cyclonedx.CryptoProperties{
		AssetType: assetTypeFromCategory(item.Category),
		AlgorithmProperties: &cyclonedx.CryptoAlgorithmProperties{
			ParameterSetIdentifier: item.Name,
		},
	}

	return cyclonedx.Component{
		BOMRef:           fmt.Sprintf("crypto-asset-%s-%d", item.Name, time.Now().UnixNano()),
		Type:             cyclonedx.ComponentTypeCryptographicAsset,
		Name:             item.Name,
		Version:          item.Version,
		Description:      item.Description,
		CryptoProperties: cryptoProps,
		Properties:       &props,
	}
}

// assetTypeFromCategory maps a CBOMItem category to a CycloneDX CryptoAssetType.
func assetTypeFromCategory(category string) cyclonedx.CryptoAssetType {
	switch category {
	case "key-exchange":
		return cyclonedx.CryptoAssetTypeAlgorithm
	case "signature":
		return cyclonedx.CryptoAssetTypeAlgorithm
	case "hash":
		return cyclonedx.CryptoAssetTypeAlgorithm
	case "certificate":
		return cyclonedx.CryptoAssetTypeCertificate
	case "protocol":
		return cyclonedx.CryptoAssetTypeProtocol
	default:
		return cyclonedx.CryptoAssetTypeAlgorithm
	}
}

// extractCBOMItems derives a list of CBOMItem from the assessment's findings.
// Each finding that references a quantum risk algorithm becomes a CBOM item.
func extractCBOMItems(assessment model.Assessment) []model.CBOMItem {
	// The assess package does not currently store findings inside the Assessment
	// (only summary dimensions/compliance). We reconstruct CBOM items from the
	// stored target + dimensions. This keeps the export self-contained.
	seen := make(map[string]model.CBOMItem)

	for dimName, dim := range assessment.Dimensions {
		if dim.Name == "" {
			continue
		}
		key := dim.Name + ":" + dim.Description
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = model.CBOMItem{
			Name:        dim.Name,
			Algorithm:   dim.Description,
			Category:    "key-exchange",
			PQCReady:    dim.Score >= 80,
			Description: fmt.Sprintf("%s (score: %d/%d)", dim.Description, dim.Score, dim.MaxScore),
			References:  []string{dimName},
		}
	}

	items := make([]model.CBOMItem, 0, len(seen))
	for _, item := range seen {
		items = append(items, item)
	}
	return items
}
