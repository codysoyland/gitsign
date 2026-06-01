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
	"fmt"

	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
)

// Config provides access to sigstore trust material (TrustedRoot)
// and service configuration (SigningConfig). Resources are loaded lazily
// and a single TUF client is shared when both come from TUF.
type Config struct {
	cfg           *config.Config
	tufClient     *tuf.Client
	trustedRoot   *root.TrustedRoot
	signingConfig *root.SigningConfig
	scFetched     bool
}

// New creates a Config for the given gitsign config.
func New(cfg *config.Config) *Config {
	return &Config{cfg: cfg}
}

// TrustedRoot returns the TrustedRoot for verification.
//   - If cfg.TrustedRoot is set, loads from that file path.
//   - Otherwise fetches from TUF (using cfg.TUFMirror if set).
func (sc *Config) TrustedRoot() (*root.TrustedRoot, error) {
	if sc.trustedRoot != nil {
		return sc.trustedRoot, nil
	}

	if sc.cfg.TrustedRoot != "" {
		tr, err := root.NewTrustedRootFromPath(sc.cfg.TrustedRoot)
		if err != nil {
			return nil, fmt.Errorf("loading trusted root from %s: %w", sc.cfg.TrustedRoot, err)
		}
		sc.trustedRoot = tr
		return tr, nil
	}

	c, err := sc.getTUFClient()
	if err != nil {
		return nil, err
	}
	tr, err := root.GetTrustedRoot(c)
	if err != nil {
		return nil, fmt.Errorf("fetching trusted root from TUF: %w", err)
	}
	sc.trustedRoot = tr
	return tr, nil
}

// SigningConfig returns the SigningConfig for service URL discovery.
//   - If cfg.SigningConfig is set, loads from that file path.
//   - Otherwise fetches from TUF (using cfg.TUFMirror if set).
//   - Returns nil (not an error) if no signing config is available.
func (sc *Config) SigningConfig() (*root.SigningConfig, error) {
	if sc.signingConfig != nil {
		return sc.signingConfig, nil
	}
	if sc.scFetched {
		return nil, nil
	}

	if sc.cfg.SigningConfig != "" {
		sgc, err := root.NewSigningConfigFromPath(sc.cfg.SigningConfig)
		if err != nil {
			return nil, fmt.Errorf("loading signing config from %s: %w", sc.cfg.SigningConfig, err)
		}
		sc.signingConfig = sgc
		sc.scFetched = true
		return sgc, nil
	}

	c, err := sc.getTUFClient()
	if err != nil {
		return nil, err
	}
	sgc, err := root.GetSigningConfig(c)
	if err != nil {
		// SigningConfig may not exist in older TUF repos — treat as absent.
		sc.scFetched = true
		return nil, nil //nolint:nilerr
	}
	sc.signingConfig = sgc
	sc.scFetched = true
	return sgc, nil
}

func (sc *Config) getTUFClient() (*tuf.Client, error) {
	if sc.tufClient != nil {
		return sc.tufClient, nil
	}
	opts := tuf.DefaultOptions()
	if sc.cfg.TUFMirror != "" {
		opts = opts.WithRepositoryBaseURL(sc.cfg.TUFMirror)
	}
	c, err := tuf.New(opts)
	if err != nil {
		return nil, fmt.Errorf("creating TUF client: %w", err)
	}
	sc.tufClient = c
	return c, nil
}

// FetchTrustedRoot is a convenience wrapper for use by the verification
// path, which only needs the TrustedRoot.
func FetchTrustedRoot(cfg *config.Config) (*root.TrustedRoot, error) {
	return New(cfg).TrustedRoot()
}
