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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyAlgorithmTests lists every KeyAlgorithm with the properties expected of its keys.
var keyAlgorithmTests = []struct {
	algorithm KeyAlgorithm
	// checkKey asserts that the key has the type and parameters of the algorithm.
	checkKey func(t *testing.T, key crypto.Signer)
	// pemType is the type of the PEM block that holds the private key.
	pemType string
}{
	{
		algorithm: KeyAlgorithmRSA,
		checkKey: func(t *testing.T, key crypto.Signer) {
			rsaKey, ok := key.(*rsa.PrivateKey)
			require.True(t, ok, "key type %T", key)
			assert.Equal(t, DefaultPrivateKeySize, rsaKey.N.BitLen())
		},
		pemType: "RSA PRIVATE KEY",
	},
	{
		algorithm: KeyAlgorithmECDSAP384,
		checkKey: func(t *testing.T, key crypto.Signer) {
			ecdsaKey, ok := key.(*ecdsa.PrivateKey)
			require.True(t, ok, "key type %T", key)
			assert.Equal(t, elliptic.P384(), ecdsaKey.Curve)
		},
		pemType: "EC PRIVATE KEY",
	},
	{
		algorithm: KeyAlgorithmMLDSA44,
		checkKey:  checkMLDSAKey(mldsa.MLDSA44()),
		pemType:   "PRIVATE KEY",
	},
	{
		algorithm: KeyAlgorithmMLDSA65,
		checkKey:  checkMLDSAKey(mldsa.MLDSA65()),
		pemType:   "PRIVATE KEY",
	},
	{
		algorithm: KeyAlgorithmMLDSA87,
		checkKey:  checkMLDSAKey(mldsa.MLDSA87()),
		pemType:   "PRIVATE KEY",
	},
}

func checkMLDSAKey(params mldsa.Parameters) func(t *testing.T, key crypto.Signer) {
	return func(t *testing.T, key crypto.Signer) {
		mldsaKey, ok := key.(*mldsa.PrivateKey)
		require.True(t, ok, "key type %T", key)
		assert.Equal(t, params, mldsaKey.PublicKey().Parameters())
	}
}

func TestGeneratePrivateKeyWithAlgorithm(t *testing.T) {
	t.Setenv("KOPS_RSA_PRIVATE_KEY_SIZE", "")

	for _, tc := range keyAlgorithmTests {
		t.Run(string(tc.algorithm), func(t *testing.T) {
			key, err := GeneratePrivateKeyWithAlgorithm(tc.algorithm)
			require.NoError(t, err)
			tc.checkKey(t, key.Key)

			// The key survives the PEM encoding that the keystore and the files on nodes hold.
			data, err := key.AsBytes()
			require.NoError(t, err)
			block, rest := pem.Decode(data)
			require.NotNil(t, block)
			assert.Empty(t, rest)
			assert.Equal(t, tc.pemType, block.Type)

			parsed, err := ParsePEMPrivateKey(data)
			require.NoError(t, err)
			assert.True(t, key.Key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(parsed.Key.Public()),
				"parsed key differs from the generated key")
		})
	}

	t.Run("unknown", func(t *testing.T) {
		_, err := GeneratePrivateKeyWithAlgorithm("DSA")
		assert.ErrorContains(t, err, `unknown key algorithm "DSA"`)
	})
}

func TestGeneratePrivateKeyUsesRSA(t *testing.T) {
	t.Setenv("KOPS_RSA_PRIVATE_KEY_SIZE", "1024")

	key, err := GeneratePrivateKey()
	require.NoError(t, err)
	rsaKey, ok := key.Key.(*rsa.PrivateKey)
	require.True(t, ok, "key type %T", key.Key)
	assert.Equal(t, 1024, rsaKey.N.BitLen())
}
