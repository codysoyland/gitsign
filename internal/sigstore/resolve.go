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
	"time"

	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
)

// ResolvedURLs holds the final service URLs to use for signing.
type ResolvedURLs struct {
	FulcioURL  string
	RekorURL   string
	TSAURL     string
	OIDCIssuer string
}

// ResolveURLs selects service URLs from the SigningConfig, with explicit
// config overrides taking precedence. If sc is nil, config values are
// returned as-is.
func ResolveURLs(cfg *config.Config, sc *root.SigningConfig) (*ResolvedURLs, error) {
	out := &ResolvedURLs{
		FulcioURL:  cfg.Fulcio,
		RekorURL:   cfg.Rekor,
		TSAURL:     cfg.TimestampURL,
		OIDCIssuer: cfg.Issuer,
	}

	if sc == nil {
		return out, nil
	}

	now := time.Now()

	if !cfg.IsExplicitlySet("fulcio") {
		if svc, err := root.SelectService(sc.FulcioCertificateAuthorityURLs(), sign.FulcioAPIVersions, now); err == nil {
			out.FulcioURL = svc.URL
		}
	}

	if !cfg.IsExplicitlySet("rekor") {
		if svc, err := root.SelectService(sc.RekorLogURLs(), sign.RekorAPIVersions, now); err == nil {
			out.RekorURL = svc.URL
		}
	}

	if !cfg.IsExplicitlySet("timestampURL") {
		if svc, err := root.SelectService(sc.TimestampAuthorityURLs(), sign.TimestampAuthorityAPIVersions, now); err == nil {
			out.TSAURL = svc.URL
		}
	}

	if !cfg.IsExplicitlySet("issuer") {
		services := sc.OIDCProviderURLs()
		if len(services) > 0 {
			out.OIDCIssuer = services[0].URL
		}
	}

	return out, nil
}

// ApplyTo returns a shallow copy of cfg with Fulcio, Rekor, TimestampURL,
// and Issuer replaced by the resolved values. This lets callers pass the
// resolved config to existing functions without changing their signatures.
func (r *ResolvedURLs) ApplyTo(cfg *config.Config) *config.Config {
	c := *cfg
	c.Fulcio = r.FulcioURL
	c.Rekor = r.RekorURL
	c.TimestampURL = r.TSAURL
	c.Issuer = r.OIDCIssuer
	return &c
}
