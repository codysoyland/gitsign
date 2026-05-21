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
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/go-git/go-git/v5/plumbing"
	cms "github.com/sigstore/gitsign/internal/fork/ietf-cms"
	"github.com/sigstore/gitsign/pkg/rekor"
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
	// Result from sigstore-go verification (populated when using VerifyWithTrustedRoot).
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

// Verify takes a context, rekor verifier client, Git object data (everything but the signature), and a Git signature.
// A VerificationSummary is returned with the signing certificate & Rekor transparency log index of the Git object, if found,
// and whether each is valid for the given Git data.
func Verify(ctx context.Context, git Verifier, rekor rekor.Verifier, data, sig []byte, detached bool) (*VerificationSummary, error) {
	claims := []Claim{}

	cert, err := git.Verify(ctx, data, sig, detached)
	if err != nil {
		return nil, err
	}
	claims = append(claims, NewClaim(ClaimValidatedSignature, true))

	if tlog, err := rekor.VerifyInclusion(ctx, sig, cert); err == nil {
		return &VerificationSummary{
			Cert:     cert,
			LogEntry: tlog,
			Claims:   claims,
		}, nil
	}

	// Legacy rekor lookup: reconstruct the raw object bytes so their hash
	// matches what git-core (and the legacy rekor entries) recorded. We
	// assume sig is the SHA-1-form signature (gpgsig for commits, in-body
	// PEM for tags) — which matches how legacy rekor entries were
	// generated. For new gpgsig-sha256 signatures there are no legacy
	// entries to look up, so this reconstruction is best-effort.
	var raw []byte
	switch {
	case bytes.HasPrefix(data, []byte("tree ")):
		raw, err = JoinCommit(&CommitSig{Payload: data, Gpgsig: sig})
	case bytes.HasPrefix(data, []byte("object ")):
		raw, err = JoinTag(&TagSig{Payload: data, InBody: sig})
	default:
		return nil, errors.New("could not determine Git object type")
	}
	if err != nil {
		return nil, err
	}
	commit, err := ObjectHash(raw)
	if err != nil {
		return nil, err
	}
	tlog, err := rekor.Verify(ctx, commit, cert)
	if err != nil {
		return nil, fmt.Errorf("failed to validate rekor entry: %w", err)
	}
	claims = append(claims, NewClaim(ClaimValidatedRekorEntry, true))

	return &VerificationSummary{
		Cert:     cert,
		LogEntry: tlog,
		Claims:   claims,
	}, nil
}

// VerifyWithTrustedRoot performs full verification of a Git signature using
// sigstore-go's unified verification. It verifies the cryptographic signature,
// certificate chain, transparency log inclusion, timestamps, and optionally
// certificate identity — all in a single call.
func VerifyWithTrustedRoot(_ context.Context, trustedRoot root.TrustedMaterial, data, sig []byte, identities ...verify.CertificateIdentity) (*VerificationSummary, error) {
	// Parse CMS/PKCS7 signature.
	var der []byte
	if blk, _ := pem.Decode(sig); blk != nil {
		der = blk.Bytes
	} else {
		der = sig
	}
	sd, err := cms.ParseSignedData(der)
	if err != nil {
		return nil, fmt.Errorf("failed to parse signature: %w", err)
	}

	// Build the SignedEntity adapter (performs CMS-specific MessageDigest check).
	entity, err := NewCMSSignedEntity(sd, data)
	if err != nil {
		return nil, fmt.Errorf("failed to build signed entity: %w", err)
	}

	// Configure verifier options based on what's available in the entity.
	var verifierOpts []verify.VerifierOption
	if len(entity.tlogEntries) > 0 {
		verifierOpts = append(verifierOpts, verify.WithTransparencyLog(1))
		if len(entity.timestamps) > 0 {
			verifierOpts = append(verifierOpts,
				verify.WithObserverTimestamps(1),
			)
		} else {
			verifierOpts = append(verifierOpts,
				verify.WithIntegratedTimestamps(1),
			)
		}
	} else if len(entity.timestamps) > 0 {
		verifierOpts = append(verifierOpts, verify.WithSignedTimestamps(1))
	} else {
		verifierOpts = append(verifierOpts, verify.WithObserverTimestamps(1))
	}

	verifier, err := verify.NewVerifier(trustedRoot, verifierOpts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create verifier: %w", err)
	}

	// Build the policy.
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
// Deprecated: Use CertVerifier.Verify instead.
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
