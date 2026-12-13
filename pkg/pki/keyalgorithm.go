/*
Copyright 2026 The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	crypto_rand "crypto/rand"
	"fmt"
)

// KeyAlgorithm identifies the algorithm and parameter set of a private key.
type KeyAlgorithm string

const (
	// KeyAlgorithmRSA is RSA with a modulus of DefaultPrivateKeySize bits, or of
	// the size in the KOPS_RSA_PRIVATE_KEY_SIZE environment variable when it is set.
	KeyAlgorithmRSA KeyAlgorithm = "RSA"
	// KeyAlgorithmECDSAP384 is ECDSA on the NIST P-384 curve.
	KeyAlgorithmECDSAP384 KeyAlgorithm = "ECDSA-P384"

	// The ML-DSA algorithms are the parameter sets of FIPS 204, in increasing
	// order of security strength, key size and signature size.
	// TLS defines ML-DSA authentication only for TLS 1.3, so a peer can present
	// a certificate with an ML-DSA key only on a TLS 1.3 connection. A
	// certificate that an ML-DSA key signed can be verified only by a peer that
	// implements ML-DSA.

	// KeyAlgorithmMLDSA44 is ML-DSA with the ML-DSA-44 parameter set.
	KeyAlgorithmMLDSA44 KeyAlgorithm = "ML-DSA-44"
	// KeyAlgorithmMLDSA65 is ML-DSA with the ML-DSA-65 parameter set.
	KeyAlgorithmMLDSA65 KeyAlgorithm = "ML-DSA-65"
	// KeyAlgorithmMLDSA87 is ML-DSA with the ML-DSA-87 parameter set.
	KeyAlgorithmMLDSA87 KeyAlgorithm = "ML-DSA-87"
)

// GeneratePrivateKey generates a private key with the algorithm that kOps uses by default.
func GeneratePrivateKey() (*PrivateKey, error) {
	return GeneratePrivateKeyWithAlgorithm(KeyAlgorithmRSA)
}

// GeneratePrivateKeyWithAlgorithm generates a private key with the given algorithm.
func GeneratePrivateKeyWithAlgorithm(algorithm KeyAlgorithm) (*PrivateKey, error) {
	switch algorithm {
	case KeyAlgorithmRSA:
		return generateRSAPrivateKey()
	case KeyAlgorithmECDSAP384:
		key, err := ecdsa.GenerateKey(elliptic.P384(), crypto_rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("error generating ECDSA private key: %w", err)
		}
		return &PrivateKey{Key: key}, nil
	case KeyAlgorithmMLDSA44:
		return generateMLDSAPrivateKey(mldsa.MLDSA44())
	case KeyAlgorithmMLDSA65:
		return generateMLDSAPrivateKey(mldsa.MLDSA65())
	case KeyAlgorithmMLDSA87:
		return generateMLDSAPrivateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("unknown key algorithm %q", algorithm)
	}
}

func generateMLDSAPrivateKey(params mldsa.Parameters) (*PrivateKey, error) {
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, fmt.Errorf("error generating %s private key: %w", params, err)
	}
	return &PrivateKey{Key: key}, nil
}
