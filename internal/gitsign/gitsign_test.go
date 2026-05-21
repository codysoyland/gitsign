// Copyright 2023 The Sigstore Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gitsign

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/sigstore/gitsign/internal/signature"
	"github.com/sigstore/gitsign/pkg/git"
)

// TestCMSSignedEntityVerify tests that a CMS-signed git commit can be parsed
// into a CMSSignedEntity and basic fields are extracted correctly.
// Full end-to-end verification with a TrustedRoot requires a VirtualSigstore
// setup and is covered by integration tests.
func TestCMSSignedEntityVerify(t *testing.T) {
	cert, priv := generateCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "tacocat",
		},
		EmailAddresses: []string{"tacocat@example.com"},
		NotBefore:      time.Now(),
		NotAfter:       time.Now().Add(5 * time.Minute),
		KeyUsage:       x509.KeyUsageDigitalSignature,
		ExtKeyUsage:    []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	})

	data, sig := generateData(t, cert, priv)

	// Parse the CMS signature into a SignedEntity.
	entity, err := git.NewCMSSignedEntityFromSig(data, sig)
	if err != nil {
		t.Fatalf("NewCMSSignedEntityFromSig() = %v", err)
	}

	// Verify cert was extracted.
	if entity.Cert() == nil {
		t.Fatal("expected certificate to be extracted")
	}
	if !entity.Cert().Equal(cert) {
		t.Error("extracted certificate does not match original")
	}

	// Verify signed message is non-empty.
	if len(entity.SignedMessage()) == 0 {
		t.Error("expected non-empty signed message")
	}

	// Verify signature content.
	sc, err := entity.SignatureContent()
	if err != nil {
		t.Fatalf("SignatureContent() = %v", err)
	}
	if len(sc.Signature()) == 0 {
		t.Error("expected non-empty signature")
	}
	if sc.EnvelopeContent() != nil {
		t.Error("expected nil envelope content for CMS")
	}
	if sc.MessageSignatureContent() == nil {
		t.Error("expected non-nil message signature content")
	}

	// Verify version.
	v, err := entity.Version()
	if err != nil {
		t.Fatalf("Version() = %v", err)
	}
	if v != "v0.3" {
		t.Errorf("Version() = %q, want %q", v, "v0.3")
	}
}

func generateCert(t *testing.T, tmpl *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("error generating private key: %v", err)
	}
	pub := &priv.PublicKey
	raw, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("error generating certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert, priv
}

func generateData(t *testing.T, cert *x509.Certificate, priv crypto.Signer) ([]byte, []byte) {
	t.Helper()
	ctx := context.Background()

	commit := object.Commit{
		Message: "hello world!",
	}
	obj := memory.NewStorage().NewEncodedObject()
	if err := commit.Encode(obj); err != nil {
		t.Fatal(err)
	}
	reader, err := obj.Reader()
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("error reading git data: %v", err)
	}

	id := &identity{
		cert: cert,
		priv: priv,
	}
	resp, err := signature.Sign(ctx, id, data, signature.SignOptions{
		Detached:     true,
		Armor:        true,
		IncludeCerts: 0,
	})
	if err != nil {
		t.Fatalf("Sign() = %v", err)
	}

	return data, resp.Signature
}

type identity struct {
	signature.Identity
	cert *x509.Certificate
	priv crypto.Signer
}

func (i *identity) Certificate() (*x509.Certificate, error) {
	return i.cert, nil
}

func (i *identity) CertificateChain() ([]*x509.Certificate, error) {
	return []*x509.Certificate{i.cert}, nil
}

func (i *identity) Signer() (crypto.Signer, error) {
	return i.priv, nil
}
