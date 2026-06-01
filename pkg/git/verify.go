//
// Copyright 2022 The Sigstore Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package git

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// VerificationSummary holds artifacts of the gitsign verification of a Git commit or tag.
type VerificationSummary struct {
	// Certificate used to sign the commit.
	Cert *x509.Certificate
	// Rekor log entry of the commit.
	LogEntry *models.LogEntryAnon
	// Result from sigstore-go verification.
	Result *verify.VerificationResult
	// List of claims about what succeeded / failed during validation.
	// This can be used to get details on what succeeded / failed during
	// validation. This is not an exhaustive list - claims may be missing
	// if validation ended early.
	Claims []Claim
}

// Claim is a key value pair representing the status of a given ClaimCondition.
type Claim struct {
	Key   ClaimCondition
	Value bool
}

type ClaimCondition string

const (
	ClaimValidatedSignature  ClaimCondition = "Validated Git signature"
	ClaimValidatedRekorEntry ClaimCondition = "Validated Rekor entry"
	ClaimValidatedCerificate ClaimCondition = "Validated Certificate claims"
)

func NewClaim(c ClaimCondition, ok bool) Claim {
	return Claim{
		Key:   c,
		Value: ok,
	}
}

// VerifyWithTrustedRoot performs full verification of a Git signature using
// sigstore-go's unified verification. It verifies the cryptographic signature,
// certificate chain, transparency log inclusion, timestamps, and optionally
// certificate identity — all in a single call.
func VerifyWithTrustedRoot(_ context.Context, trustedRoot root.TrustedMaterial, data, sig []byte, identities ...verify.CertificateIdentity) (*VerificationSummary, error) {
	entity, err := NewCMSSignedEntityFromSig(data, sig)
	if err != nil {
		return nil, fmt.Errorf("failed to build signed entity: %w", err)
	}

	var verifierOpts []verify.VerifierOption
	switch {
	case len(entity.tlogEntries) > 0:
		verifierOpts = append(verifierOpts, verify.WithTransparencyLog(1))
		if len(entity.timestamps) > 0 {
			verifierOpts = append(verifierOpts, verify.WithObserverTimestamps(1))
		} else {
			verifierOpts = append(verifierOpts, verify.WithIntegratedTimestamps(1))
		}
	case len(entity.timestamps) > 0:
		verifierOpts = append(verifierOpts, verify.WithSignedTimestamps(1))
	default:
		verifierOpts = append(verifierOpts, verify.WithObserverTimestamps(1))
	}

	verifier, err := verify.NewVerifier(trustedRoot, verifierOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create verifier: %w", err)
	}

	policyOpts := make([]verify.PolicyOption, 0, len(identities)+1)
	if len(identities) > 0 {
		for _, id := range identities {
			policyOpts = append(policyOpts, verify.WithCertificateIdentity(id))
		}
	} else {
		policyOpts = append(policyOpts, verify.WithoutIdentitiesUnsafe())
	}
	policy := verify.NewPolicy(
		verify.WithArtifact(bytes.NewReader(entity.SignedMessage())),
		policyOpts...,
	)

	result, err := verifier.Verify(entity, policy)
	if err != nil {
		return nil, fmt.Errorf("verification failed: %w", err)
	}

	claims := []Claim{
		NewClaim(ClaimValidatedSignature, true),
		NewClaim(ClaimValidatedRekorEntry, len(entity.tlogEntries) > 0),
	}
	if len(identities) > 0 {
		claims = append(claims, NewClaim(ClaimValidatedCerificate, true))
	}

	return &VerificationSummary{
		Cert:   entity.Cert(),
		Result: result,
		Claims: claims,
	}, nil
}

// VerifySignature verifies for a given Git data + signature pair.
//
// Data should be the Git data that was signed (i.e. everything in the commit
// besides the signature). Note: passing in the commit object itself will not
// work.
//
// Signatures should be CMS/PKCS7 formatted.
//
// Deprecated: Use VerifyWithTrustedRoot instead.
func VerifySignature(data, sig []byte, detached bool, rootCerts, intermediates *x509.CertPool) (*x509.Certificate, error) {
	v, err := NewCertVerifier(WithRootPool(rootCerts), WithIntermediatePool(intermediates))
	if err != nil {
		return nil, err
	}

	return v.Verify(context.Background(), data, sig, detached)
}

// ObjectHash returns the git-core hash of an object given its raw bytes
// (the same bytes git stores in the object database, without the
// "<type> <size>\0" prefix). The object type is inferred from the first
// header line: "tree " for commits, "object " for tags.
func ObjectHash(raw []byte) (string, error) {
	var objType plumbing.ObjectType
	switch {
	case bytes.HasPrefix(raw, []byte("tree ")):
		objType = plumbing.CommitObject
	case bytes.HasPrefix(raw, []byte("object ")):
		objType = plumbing.TagObject
	default:
		return "", errors.New("could not determine Git object type")
	}

	obj := &plumbing.MemoryObject{}
	obj.SetType(objType)
	if _, err := obj.Write(raw); err != nil {
		return "", err
	}
	return obj.Hash().String(), nil
}
