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
	"fmt"

	"github.com/sigstore/gitsign/internal/config"
	gsigstore "github.com/sigstore/gitsign/internal/sigstore"
	"github.com/sigstore/gitsign/pkg/git"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

type Verifier struct {
	trustedRoot root.TrustedMaterial
	identities  []verify.CertificateIdentity
}

// NewVerifier creates a Verifier using sigstore-go for verification.
// Identity checking is optional — if no identities are provided, identity
// claims will not be validated (and the ClaimValidatedCertificate claim
// will be false).
func NewVerifier(cfg *config.Config, identities ...verify.CertificateIdentity) (*Verifier, error) {
	tr, err := gsigstore.FetchTrustedRoot(cfg)
	if err != nil {
		return nil, fmt.Errorf("error fetching trusted root: %w", err)
	}

	return &Verifier{
		trustedRoot: tr,
		identities:  identities,
	}, nil
}

func (v *Verifier) Verify(ctx context.Context, data []byte, sig []byte, _ bool) (*git.VerificationSummary, error) {
	return git.VerifyWithTrustedRoot(ctx, v.trustedRoot, data, sig, v.identities...)
}
