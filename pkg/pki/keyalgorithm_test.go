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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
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
	// signatureAlgorithm is the algorithm of the signatures that the key makes on certificates.
	signatureAlgorithm x509.SignatureAlgorithm
	// serverKeyUsage is the key usage of a "server" certificate for the key.
	serverKeyUsage x509.KeyUsage
}{
	{
		algorithm: KeyAlgorithmRSA,
		checkKey: func(t *testing.T, key crypto.Signer) {
			rsaKey, ok := key.(*rsa.PrivateKey)
			require.True(t, ok, "key type %T", key)
			assert.Equal(t, DefaultPrivateKeySize, rsaKey.N.BitLen())
		},
		pemType:            "RSA PRIVATE KEY",
		signatureAlgorithm: x509.SHA256WithRSA,
		serverKeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	},
	{
		algorithm: KeyAlgorithmECDSAP384,
		checkKey: func(t *testing.T, key crypto.Signer) {
			ecdsaKey, ok := key.(*ecdsa.PrivateKey)
			require.True(t, ok, "key type %T", key)
			assert.Equal(t, elliptic.P384(), ecdsaKey.Curve)
		},
		pemType:            "EC PRIVATE KEY",
		signatureAlgorithm: x509.ECDSAWithSHA384,
		serverKeyUsage:     x509.KeyUsageDigitalSignature,
	},
	{
		algorithm:          KeyAlgorithmMLDSA44,
		checkKey:           checkMLDSAKey(mldsa.MLDSA44()),
		pemType:            "PRIVATE KEY",
		signatureAlgorithm: x509.MLDSA44,
		serverKeyUsage:     x509.KeyUsageDigitalSignature,
	},
	{
		algorithm:          KeyAlgorithmMLDSA65,
		checkKey:           checkMLDSAKey(mldsa.MLDSA65()),
		pemType:            "PRIVATE KEY",
		signatureAlgorithm: x509.MLDSA65,
		serverKeyUsage:     x509.KeyUsageDigitalSignature,
	},
	{
		algorithm:          KeyAlgorithmMLDSA87,
		checkKey:           checkMLDSAKey(mldsa.MLDSA87()),
		pemType:            "PRIVATE KEY",
		signatureAlgorithm: x509.MLDSA87,
		serverKeyUsage:     x509.KeyUsageDigitalSignature,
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

// TestIssueCertKeyAlgorithms issues a CA and a server certificate for every
// pair of CA and leaf key algorithms, and verifies the resulting chain.
func TestIssueCertKeyAlgorithms(t *testing.T) {
	// The RSA key size has no bearing on what is tested here.
	t.Setenv("KOPS_RSA_PRIVATE_KEY_SIZE", "1024")
	ctx := context.Background()

	for _, ca := range keyAlgorithmTests {
		caKey, err := GeneratePrivateKeyWithAlgorithm(ca.algorithm)
		require.NoError(t, err)
		caCert, _, _, err := IssueCert(ctx, &IssueCertRequest{
			Type:       "ca",
			Subject:    pkix.Name{CommonName: "Test CA"},
			PrivateKey: caKey,
		}, nil)
		require.NoError(t, err)
		assert.Equal(t, ca.signatureAlgorithm, caCert.Certificate.SignatureAlgorithm)
		assert.Equal(t, x509.KeyUsageCertSign|x509.KeyUsageCRLSign, caCert.Certificate.KeyUsage)

		roots := x509.NewCertPool()
		roots.AddCert(caCert.Certificate)

		for _, leaf := range keyAlgorithmTests {
			t.Run(string(ca.algorithm)+"/"+string(leaf.algorithm), func(t *testing.T) {
				leafKey, err := GeneratePrivateKeyWithAlgorithm(leaf.algorithm)
				require.NoError(t, err)

				cert, _, _, err := IssueCert(ctx, &IssueCertRequest{
					Signer:         "ca",
					Type:           "server",
					Subject:        pkix.Name{CommonName: "server"},
					AlternateNames: []string{"server.example.com"},
					PrivateKey:     leafKey,
				}, &mockKeystore{t: t, signer: "ca", cert: caCert, key: caKey})
				require.NoError(t, err)

				assert.True(t, leafKey.Key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.Certificate.PublicKey),
					"certificate does not carry the public key of the leaf key")

				// The CA key determines the signature algorithm, whatever the leaf key is.
				assert.Equal(t, ca.signatureAlgorithm, cert.Certificate.SignatureAlgorithm)
				assert.Equal(t, leaf.serverKeyUsage, cert.Certificate.KeyUsage)

				_, err = cert.Certificate.Verify(x509.VerifyOptions{
					Roots:     roots,
					DNSName:   "server.example.com",
					KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				})
				assert.NoError(t, err)
			})
		}
	}
}
