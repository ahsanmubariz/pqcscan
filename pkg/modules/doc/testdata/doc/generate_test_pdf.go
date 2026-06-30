//go:build ignore

// Command generate_test_pdf produces a minimal PDF file containing crypto
// reference text for use as a test fixture. Run with:
//
//	go run testdata/doc/generate_test_pdf.go
//
// The output is committed as testdata/doc/sample.pdf.
package main

import (
	"fmt"
	"os"
)

func main() {
	// Build a minimal PDF with one page containing the text above.
	// PDF structure: header, objects, xref, trailer.
	pageContent := fmt.Sprintf("BT /F1 12 Tf 72 720 Td %d TL\n", 14)
	lines := []string{
		"Cryptography Audit Report - PDF Sample",
		"",
		"Algorithms: RSA-2048 and RSA-4096 are used for TLS certificates.",
		"Encryption: AES-256-GCM for data at rest. ECDH for key exchange.",
		"Hashing: SHA-256 for integrity. SHA-3 for new designs.",
		"Signatures: Ed25519 for SSH. ML-KEM and ML-DSA for post-quantum.",
		"Protocols: TLS 1.3 is required. TLS 1.2 is deprecated. IPsec for VPN.",
		"Certificates: X.509 with 4096-bit keys. Public key and private key management.",
	}
	for i, line := range lines {
		if i == 0 {
			pageContent += fmt.Sprintf("(%s) Tj\n", line)
		} else {
			pageContent += fmt.Sprintf("0 -16 Td (%s) Tj\n", line)
		}
	}
	pageContent += "ET"

	objects := make([]string, 0, 6)
	objects = append(objects, "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")                                                                                           // Object 1: Catalog
	objects = append(objects, "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")                                                                                   // Object 2: Pages
	objects = append(objects, fmt.Sprintf("3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n")) // Object 3: Page
	objects = append(objects, fmt.Sprintf("4 0 obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n", len(pageContent), pageContent))                                         // Object 4: Content stream
	objects = append(objects, "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")                                                                      // Object 5: Font

	pdf := "%PDF-1.4\n"
	offsets := make([]int, len(objects)+1)
	for i, obj := range objects {
		offsets[i+1] = len(pdf)
		pdf += obj
	}

	xrefOffset := len(pdf)
	pdf += "xref\n"
	pdf += fmt.Sprintf("0 %d\n", len(objects)+1)
	pdf += "0000000000 65535 f \n"
	for i := 1; i <= len(objects); i++ {
		pdf += fmt.Sprintf("%010d 00000 n \n", offsets[i])
	}

	pdf += "trailer\n"
	pdf += "<< /Size 6 /Root 1 0 R >>\n"
	pdf += "startxref\n"
	pdf += fmt.Sprintf("%d\n", xrefOffset)
	pdf += "%%EOF\n"

	if err := os.WriteFile("sample.pdf", []byte(pdf), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write sample.pdf: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("sample.pdf generated successfully")
}
