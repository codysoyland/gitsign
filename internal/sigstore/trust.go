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

package sigstore

import (
	"crypto/x509"
	"fmt"

	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/sigstore-go/pkg/root"
)

// FetchTrustedRoot returns a sigstore-go TrustedRoot for the given config.
// If a custom Fulcio root is configured, only that root is loaded (the
// caller is responsible for ensuring other trust material is available).
// Otherwise the canonical Sigstore trusted root is fetched from TUF.
func FetchTrustedRoot(_ *config.Config) (*root.TrustedRoot, error) {
	// TODO: support custom trust roots via config (e.g. cfg.FulcioRoot,
	// custom Rekor, custom TSA). For now we always use the public Sigstore
	// trusted root from TUF.
	tr, err := root.FetchTrustedRoot()
	if err != nil {
		return nil, fmt.Errorf("fetching trusted root: %w", err)
	}
	return tr, nil
}

// CertPoolsFromTrustedRoot extracts x509.CertPool objects from a TrustedRoot
// for backward compatibility with code that still uses cert pools.
func CertPoolsFromTrustedRoot(tr *root.TrustedRoot) (roots *x509.CertPool, intermediates *x509.CertPool) {
	roots = x509.NewCertPool()
	intermediates = x509.NewCertPool()

	for _, ca := range tr.FulcioCertificateAuthorities() {
		fca, ok := ca.(*root.FulcioCertificateAuthority)
		if !ok {
			continue
		}
		if fca.Root != nil {
			roots.AddCert(fca.Root)
		}
		for _, ic := range fca.Intermediates {
			intermediates.AddCert(ic)
		}
	}

	return roots, intermediates
}
