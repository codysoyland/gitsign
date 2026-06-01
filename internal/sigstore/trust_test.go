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
	"os"
	"path/filepath"
	"testing"

	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/sigstore-go/pkg/root"
)

func TestSigstoreConfig_TrustedRootFromPath(t *testing.T) {
	// Write a minimal trusted root JSON to a temp file.
	tr, err := root.FetchTrustedRoot()
	if err != nil {
		t.Skipf("skipping: cannot fetch trusted root from TUF: %v", err)
	}

	b, err := tr.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "trusted-root.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{TrustedRoot: path}
	sc := New(cfg)

	got, err := sc.TrustedRoot()
	if err != nil {
		t.Fatalf("TrustedRoot() error: %v", err)
	}
	if got == nil {
		t.Fatal("TrustedRoot() returned nil")
	}

	// Calling again should return cached value.
	got2, err := sc.TrustedRoot()
	if err != nil {
		t.Fatal(err)
	}
	if got != got2 {
		t.Error("expected cached TrustedRoot on second call")
	}
}

func TestSigstoreConfig_SigningConfigFromPath(t *testing.T) {
	// Create a signing config and write to temp file.
	sc, err := root.NewSigningConfig(
		root.SigningConfigMediaType02,
		[]root.Service{validService("https://fulcio.test")},
		nil, nil, root.ServiceConfiguration{}, nil, root.ServiceConfiguration{},
	)
	if err != nil {
		t.Fatal(err)
	}
	b, err := sc.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "signing-config.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{SigningConfig: path}
	ssc := New(cfg)

	got, err := ssc.SigningConfig()
	if err != nil {
		t.Fatalf("SigningConfig() error: %v", err)
	}
	if got == nil {
		t.Fatal("SigningConfig() returned nil")
	}

	services := got.FulcioCertificateAuthorityURLs()
	if len(services) == 0 || services[0].URL != "https://fulcio.test" {
		t.Errorf("unexpected Fulcio URL from signing config: %v", services)
	}
}

func TestSigstoreConfig_SigningConfigNilWhenAbsent(t *testing.T) {
	// No file path, no TUF mirror — SigningConfig should gracefully return nil.
	// We can't easily test the TUF fallback in a unit test without network,
	// but we can test that a bad file path returns an error.
	cfg := &config.Config{SigningConfig: "/nonexistent/signing-config.json"}
	ssc := New(cfg)

	_, err := ssc.SigningConfig()
	if err == nil {
		t.Error("expected error for nonexistent signing config path")
	}
}
