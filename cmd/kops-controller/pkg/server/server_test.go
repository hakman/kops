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

package server

import (
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/util/sets"
	"k8s.io/kops/pkg/bootstrap"
	"k8s.io/kops/pkg/pki"
	"k8s.io/kops/upup/pkg/fi"
)

// TestIssueCertPublicKeyEncoding checks which encodings and algorithms of a
// node's public key the server issues a certificate for.
func TestIssueCertPublicKeyEncoding(t *testing.T) {
	// The RSA key size has no bearing on what is tested here.
	t.Setenv("KOPS_RSA_PRIVATE_KEY_SIZE", "1024")
	ctx := context.Background()

	caCert, caKey, _, err := pki.IssueCert(ctx, &pki.IssueCertRequest{
		Type:    "ca",
		Subject: pkix.Name{CommonName: fi.CertificateIDCA},
	}, nil)
	require.NoError(t, err)

	s := &Server{
		certNames: sets.New("kubelet-server"),
		keystore: &keystore{
			keys: map[string]keystoreEntry{
				fi.CertificateIDCA: {certificate: caCert, key: caKey},
			},
		},
	}
	id := &bootstrap.VerifyResult{
		NodeName:         "node1",
		CertificateNames: []string{"node1.internal.example.com"},
	}

	for _, tc := range []struct {
		name      string
		algorithm pki.KeyAlgorithm
		pemType   string
		// keyUsage is the expected key usage of the issued certificate.
		keyUsage x509.KeyUsage
		wantErr  string
	}{
		{
			name:      "nodeup type with RSA key",
			algorithm: pki.KeyAlgorithmRSA,
			pemType:   "RSA PUBLIC KEY",
			keyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		},
		{
			name:      "nodeup type with ECDSA key",
			algorithm: pki.KeyAlgorithmECDSAP384,
			pemType:   "RSA PUBLIC KEY",
			keyUsage:  x509.KeyUsageDigitalSignature,
		},
		{
			name:      "PKIX type with RSA key",
			algorithm: pki.KeyAlgorithmRSA,
			pemType:   "PUBLIC KEY",
			keyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		},
		{
			name:      "PKIX type with ECDSA key",
			algorithm: pki.KeyAlgorithmECDSAP384,
			pemType:   "PUBLIC KEY",
			keyUsage:  x509.KeyUsageDigitalSignature,
		},
		{
			name:      "PKIX type with ML-DSA key",
			algorithm: pki.KeyAlgorithmMLDSA65,
			pemType:   "PUBLIC KEY",
			keyUsage:  x509.KeyUsageDigitalSignature,
		},
		{
			name:      "unexpected type",
			algorithm: pki.KeyAlgorithmECDSAP384,
			pemType:   "EC PUBLIC KEY",
			wantErr:   `unexpected key type "EC PUBLIC KEY"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := pki.GeneratePrivateKeyWithAlgorithm(tc.algorithm)
			require.NoError(t, err)
			der, err := x509.MarshalPKIXPublicKey(key.Key.Public())
			require.NoError(t, err)
			pubKey := string(pem.EncodeToMemory(&pem.Block{Type: tc.pemType, Bytes: der}))

			certPEM, err := s.issueCert(ctx, "kubelet-server", pubKey, id, 24, nil)
			if tc.wantErr != "" {
				assert.ErrorContains(t, err, tc.wantErr)
				return
			}
			require.NoError(t, err)

			cert, err := pki.ParsePEMCertificate([]byte(certPEM))
			require.NoError(t, err)
			assert.True(t, key.Key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(cert.Certificate.PublicKey),
				"certificate is not for the node's key")
			assert.Equal(t, tc.keyUsage, cert.Certificate.KeyUsage)
			assert.Equal(t, "node1", cert.Subject.CommonName)
			assert.Equal(t, []string{"node1.internal.example.com"}, cert.Certificate.DNSNames)
		})
	}
}
