# Cryptography Policy Document

## Overview

This document describes the cryptographic standards used by our organization.

## Algorithms

We use RSA-2048 for signing and AES-256-GCM for encryption.
For key exchange, we rely on ECDH over the P-256 curve.
Our TLS 1.3 configuration enforces forward secrecy.

## Post-Quantum Readiness

We are evaluating ML-KEM (Kyber) for key encapsulation and ML-DSA (Dilithium)
for digital signatures. SLH-DSA (SPHINCS+) is also under consideration for
hash-based signatures.

## Certificate Infrastructure

All services use X.509 certificates with 4096-bit RSA keys.
The certificate chain is validated against our internal CA.
Each node stores its private key in an HSM.

## Hashing

SHA-256 is used for integrity checks. SHA-3 is preferred for new designs.
Ed25519 is used for SSH host keys and user authentication.

## Protocols

- TLS 1.2 is being phased out in favor of TLS 1.3.
- SSH access is restricted to Ed25519 key-based authentication.
- IPsec VPN tunnels use AES-256 with SHA-256 for integrity.
