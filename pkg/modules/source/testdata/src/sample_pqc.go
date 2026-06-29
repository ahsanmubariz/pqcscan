package pqc

import (
	"crypto/mldsa"
	"crypto/mlkem"
)

// GenerateMLKEM768 generates a post-quantum ML-KEM-768 key pair.
func GenerateMLKEM768() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

// GenerateMLDSA65 generates a post-quantum ML-DSA-65 key pair.
func GenerateMLDSA65() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(nil, mldsa.MLDSA65)
}
