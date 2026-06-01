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
	"testing"
	"time"

	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/sigstore-go/pkg/root"
)

func validService(url string) root.Service {
	return root.Service{
		URL:                 url,
		MajorAPIVersion:     1,
		ValidityPeriodStart: time.Now().Add(-time.Hour),
	}
}

func TestResolveURLs_NilSigningConfig(t *testing.T) {
	cfg := &config.Config{
		Fulcio:       "https://fulcio.example.com",
		Rekor:        "https://rekor.example.com",
		TimestampURL: "https://tsa.example.com",
		Issuer:       "https://issuer.example.com",
	}
	urls, err := ResolveURLs(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if urls.FulcioURL != cfg.Fulcio {
		t.Errorf("FulcioURL = %q, want %q", urls.FulcioURL, cfg.Fulcio)
	}
	if urls.RekorURL != cfg.Rekor {
		t.Errorf("RekorURL = %q, want %q", urls.RekorURL, cfg.Rekor)
	}
	if urls.TSAURL != cfg.TimestampURL {
		t.Errorf("TSAURL = %q, want %q", urls.TSAURL, cfg.TimestampURL)
	}
	if urls.OIDCIssuer != cfg.Issuer {
		t.Errorf("OIDCIssuer = %q, want %q", urls.OIDCIssuer, cfg.Issuer)
	}
}

func TestResolveURLs_SigningConfigOverridesDefaults(t *testing.T) {
	cfg, _ := config.Get()

	sc, err := root.NewSigningConfig(
		root.SigningConfigMediaType02,
		[]root.Service{validService("https://fulcio.private.dev")},
		[]root.Service{validService("https://oidc.private.dev")},
		[]root.Service{validService("https://rekor.private.dev")},
		root.ServiceConfiguration{},
		[]root.Service{validService("https://tsa.private.dev")},
		root.ServiceConfiguration{},
	)
	if err != nil {
		t.Fatal(err)
	}

	urls, err := ResolveURLs(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}
	if urls.FulcioURL != "https://fulcio.private.dev" {
		t.Errorf("FulcioURL = %q, want %q", urls.FulcioURL, "https://fulcio.private.dev")
	}
	if urls.RekorURL != "https://rekor.private.dev" {
		t.Errorf("RekorURL = %q, want %q", urls.RekorURL, "https://rekor.private.dev")
	}
	if urls.TSAURL != "https://tsa.private.dev" {
		t.Errorf("TSAURL = %q, want %q", urls.TSAURL, "https://tsa.private.dev")
	}
	if urls.OIDCIssuer != "https://oidc.private.dev" {
		t.Errorf("OIDCIssuer = %q, want %q", urls.OIDCIssuer, "https://oidc.private.dev")
	}
}

func TestResolveURLs_ExplicitConfigOverridesSigningConfig(t *testing.T) {
	cfg, _ := config.Get()
	// Simulate explicit user override of Fulcio URL via env/git config.
	cfg.Fulcio = "https://fulcio.override.dev"
	// Mark it as explicitly set — in real usage this happens in config.Get().
	// We use a test helper approach: re-check IsExplicitlySet after setting.
	// Since we can't directly set overrides from outside the package, we
	// test by setting an env var and calling Get().
	t.Setenv("GITSIGN_FULCIO_URL", "https://fulcio.override.dev")
	cfg, _ = config.Get()

	sc, err := root.NewSigningConfig(
		root.SigningConfigMediaType02,
		[]root.Service{validService("https://fulcio.private.dev")},
		[]root.Service{validService("https://oidc.private.dev")},
		[]root.Service{validService("https://rekor.private.dev")},
		root.ServiceConfiguration{},
		[]root.Service{validService("https://tsa.private.dev")},
		root.ServiceConfiguration{},
	)
	if err != nil {
		t.Fatal(err)
	}

	urls, err := ResolveURLs(cfg, sc)
	if err != nil {
		t.Fatal(err)
	}

	// Fulcio was explicitly set — should NOT be overridden by SigningConfig.
	if urls.FulcioURL != "https://fulcio.override.dev" {
		t.Errorf("FulcioURL = %q, want %q", urls.FulcioURL, "https://fulcio.override.dev")
	}
	// Rekor was not explicitly set — should come from SigningConfig.
	if urls.RekorURL != "https://rekor.private.dev" {
		t.Errorf("RekorURL = %q, want %q", urls.RekorURL, "https://rekor.private.dev")
	}
}

func TestResolveURLs_ApplyTo(t *testing.T) {
	cfg := &config.Config{
		Fulcio:        "https://original.dev",
		Rekor:         "https://original.dev",
		TimestampURL:  "",
		Issuer:        "https://original.dev",
		CommitterName: "test",
	}

	urls := &ResolvedURLs{
		FulcioURL:  "https://resolved.dev",
		RekorURL:   "https://resolved.dev",
		TSAURL:     "https://resolved-tsa.dev",
		OIDCIssuer: "https://resolved-oidc.dev",
	}

	resolved := urls.ApplyTo(cfg)

	// Resolved fields should be updated.
	if resolved.Fulcio != urls.FulcioURL {
		t.Errorf("Fulcio = %q, want %q", resolved.Fulcio, urls.FulcioURL)
	}
	if resolved.Rekor != urls.RekorURL {
		t.Errorf("Rekor = %q, want %q", resolved.Rekor, urls.RekorURL)
	}
	if resolved.TimestampURL != urls.TSAURL {
		t.Errorf("TimestampURL = %q, want %q", resolved.TimestampURL, urls.TSAURL)
	}
	if resolved.Issuer != urls.OIDCIssuer {
		t.Errorf("Issuer = %q, want %q", resolved.Issuer, urls.OIDCIssuer)
	}

	// Non-URL fields should be preserved.
	if resolved.CommitterName != "test" {
		t.Errorf("CommitterName = %q, want %q", resolved.CommitterName, "test")
	}

	// Original should be unmodified.
	if cfg.Fulcio != "https://original.dev" {
		t.Error("original config was mutated")
	}
}
