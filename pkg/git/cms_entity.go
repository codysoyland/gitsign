// Copyright 2024 The Sigstore Authors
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

package git

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"

	"github.com/github/smimesign/ietf-cms/oid"
	"github.com/github/smimesign/ietf-cms/protocol"
	cms "github.com/sigstore/gitsign/internal/fork/ietf-cms"
	rekoroid "github.com/sigstore/gitsign/internal/rekor/oid"
	rekorpb "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/tlog"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/proto"
)

// CMSSignedEntity adapts a CMS/PKCS7 signature to sigstore-go's SignedEntity
// interface, allowing verification via verify.Verifier.Verify().
type CMSSignedEntity struct {
	verify.BaseSignedEntity

	cert          *x509.Certificate
	signature     []byte
	signedMessage []byte
	tlogEntries   []*tlog.Entry
	timestamps    [][]byte
	hasPromise    bool
	hasProof      bool
}

// NewCMSSignedEntityFromSig is a convenience wrapper that PEM-decodes and parses
// a CMS/PKCS7 signature before building a CMSSignedEntity.
func NewCMSSignedEntityFromSig(data, sig []byte) (*CMSSignedEntity, error) {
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
	return NewCMSSignedEntity(sd, data)
}

// NewCMSSignedEntity parses a CMS/PKCS7 signature and the original signed data
// into a SignedEntity suitable for sigstore-go verification.
//
// It performs the CMS-specific check that the MessageDigest attribute in
// SignedAttrs matches the hash of the original data, binding the git content
// to the cryptographic signature.
func NewCMSSignedEntity(sd *cms.SignedData, data []byte) (*CMSSignedEntity, error) {
	raw := sd.Raw()

	if len(raw.SignerInfos) == 0 {
		return nil, fmt.Errorf("no signers found in signature")
	}
	si := raw.SignerInfos[0]

	// Verify the ContentType attribute matches.
	siContentType, err := si.GetContentTypeAttribute()
	if err != nil {
		return nil, fmt.Errorf("error getting ContentType attribute: %w", err)
	}
	if !siContentType.Equal(raw.EncapContentInfo.EContentType) {
		return nil, fmt.Errorf("invalid SignerInfo ContentType attribute")
	}

	// Verify MessageDigest binds the git content to SignedAttrs.
	hash, err := si.Hash()
	if err != nil {
		return nil, fmt.Errorf("error getting hash algorithm: %w", err)
	}
	dgst := hash.New()
	if _, err := dgst.Write(data); err != nil {
		return nil, err
	}
	messageDigest, err := si.GetMessageDigestAttribute()
	if err != nil {
		return nil, fmt.Errorf("error getting MessageDigest attribute: %w", err)
	}
	if !bytes.Equal(messageDigest, dgst.Sum(nil)) {
		return nil, fmt.Errorf("invalid message digest")
	}

	// Get the DER-encoded SignedAttrs — this is the actual signed message.
	signedMessage, err := si.SignedAttrs.MarshaledForVerification()
	if err != nil {
		return nil, fmt.Errorf("error marshaling signed attrs: %w", err)
	}

	// Find the signer certificate.
	certs, err := sd.GetCertificates()
	if err != nil {
		return nil, fmt.Errorf("error getting certificates: %w", err)
	}
	cert, err := si.FindCertificate(certs)
	if err != nil {
		return nil, fmt.Errorf("error finding signer certificate: %w", err)
	}

	entity := &CMSSignedEntity{
		cert:          cert,
		signature:     si.Signature,
		signedMessage: signedMessage,
	}

	// Extract tlog entry from unsigned attrs (optional — not present for
	// legacy online-mode signatures).
	if tlogEntry, err := extractTlogEntry(si.UnsignedAttrs, signedMessage, si.Signature, cert); err == nil && tlogEntry != nil {
		entity.tlogEntries = []*tlog.Entry{tlogEntry}
		if tlogEntry.HasInclusionPromise() {
			entity.hasPromise = true
		}
		if tlogEntry.HasInclusionProof() {
			entity.hasProof = true
		}
	}

	// Extract RFC3161 timestamps from unsigned attrs (optional).
	entity.timestamps = extractTimestamps(si.UnsignedAttrs)

	return entity, nil
}

func (e *CMSSignedEntity) VerificationContent() (verify.VerificationContent, error) {
	return bundle.NewCertificate(e.cert), nil
}

func (e *CMSSignedEntity) HasInclusionPromise() bool {
	return e.hasPromise
}

func (e *CMSSignedEntity) HasInclusionProof() bool {
	return e.hasProof
}

func (e *CMSSignedEntity) TlogEntries() ([]*tlog.Entry, error) {
	return e.tlogEntries, nil
}

func (e *CMSSignedEntity) Timestamps() ([][]byte, error) {
	return e.timestamps, nil
}

func (e *CMSSignedEntity) Version() (string, error) {
	return "v0.3", nil
}

func (e *CMSSignedEntity) SignatureContent() (verify.SignatureContent, error) {
	h := sha256.Sum256(e.signedMessage)
	return &cmsMessageSignature{
		digest:    h[:],
		algorithm: "SHA2_256",
		signature: e.signature,
	}, nil
}

// SignedMessage returns the DER-encoded SignedAttrs that were signed.
// This is the artifact to provide to verify.WithArtifact().
func (e *CMSSignedEntity) SignedMessage() []byte {
	return e.signedMessage
}

// Cert returns the signing certificate.
func (e *CMSSignedEntity) Cert() *x509.Certificate {
	return e.cert
}

// cmsMessageSignature implements verify.SignatureContent for a CMS signature.
type cmsMessageSignature struct {
	digest    []byte
	algorithm string
	signature []byte
}

func (m *cmsMessageSignature) Signature() []byte {
	return m.signature
}

func (m *cmsMessageSignature) EnvelopeContent() verify.EnvelopeContent {
	return nil
}

func (m *cmsMessageSignature) MessageSignatureContent() verify.MessageSignatureContent {
	return m
}

func (m *cmsMessageSignature) Digest() []byte {
	return m.digest
}

func (m *cmsMessageSignature) DigestAlgorithm() string {
	return m.algorithm
}

var oidRekorTransparencyLogEntry = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 3, 1}

// extractTlogEntry extracts a Rekor TransparencyLogEntry from CMS unsigned
// attributes and converts it to a sigstore-go tlog.Entry.
func extractTlogEntry(attrs protocol.Attributes, message, sig []byte, cert *x509.Certificate) (*tlog.Entry, error) {
	rv, err := attrs.GetOnlyAttributeValueBytes(oidRekorTransparencyLogEntry)
	if err != nil {
		return nil, err
	}

	var b []byte
	if _, err := asn1.Unmarshal(rv.FullBytes, &b); err != nil {
		return nil, fmt.Errorf("asn1 unmarshal: %w", err)
	}

	pb := new(rekorpb.TransparencyLogEntry)
	if err := proto.Unmarshal(b, pb); err != nil {
		return nil, fmt.Errorf("proto unmarshal: %w", err)
	}

	// The body was cleared before storage — reconstruct it using the
	// existing helper that rebuilds a HashedRekord from signature components.
	if len(pb.CanonicalizedBody) == 0 {
		lea, err := rekoroid.ToLogEntry(context.TODO(), message, sig, cert, attrs)
		if err != nil {
			return nil, fmt.Errorf("reconstructing tlog body: %w", err)
		}
		if body, ok := lea.Body.(string); ok {
			pb.CanonicalizedBody = []byte(body)
		}
	}

	return tlog.ParseTransparencyLogEntry(pb)
}

// extractTimestamps extracts RFC3161 timestamp token bytes from CMS unsigned attributes.
func extractTimestamps(attrs protocol.Attributes) [][]byte {
	rv, err := attrs.GetOnlyAttributeValueBytes(oid.AttributeTimeStampToken)
	if err != nil {
		return nil
	}
	return [][]byte{rv.FullBytes}
}
