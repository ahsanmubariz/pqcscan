package main

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
)

// GenerateRSAKey demonstrates classical RSA key generation.
func GenerateRSAKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(nil, 2048)
}

// GenerateECDSAKey demonstrates ECDSA key generation on P-256.
func GenerateECDSAKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), nil)
}

func main() {
	fmt.Println("hello", dsa.PublicKey{}, x509.Certificate{})
}
