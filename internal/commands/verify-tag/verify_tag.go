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

package verifytag

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"os"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/sigstore/gitsign/internal/commands/verify"
	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/gitsign/internal/gitsign"
	"github.com/sigstore/gitsign/pkg/git"
	sgverify "github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/spf13/cobra"
)

type options struct {
	Config *config.Config

	CertificateIdentity        string
	CertificateIdentityRegex   string
	CertificateOIDCIssuer      string
	CertificateOIDCIssuerRegex string
}

func (o *options) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.CertificateIdentity, "certificate-identity", "", "the identity expected in a valid Fulcio certificate, e.g. user@example.com")
	cmd.Flags().StringVar(&o.CertificateIdentityRegex, "certificate-identity-regexp", "", "a regex for the identity expected in a valid Fulcio certificate")
	cmd.Flags().StringVar(&o.CertificateOIDCIssuer, "certificate-oidc-issuer", "", "the OIDC issuer expected in a valid Fulcio certificate, e.g. https://token.actions.githubusercontent.com")
	cmd.Flags().StringVar(&o.CertificateOIDCIssuerRegex, "certificate-oidc-issuer-regexp", "", "a regex for the OIDC issuer expected in a valid Fulcio certificate")
}

func (o *options) Run(_ io.Writer, args []string) error {
	ctx := context.Background()
	repo, err := gogit.PlainOpenWithOptions(".", &gogit.PlainOpenOptions{
		DetectDotGit: true,
	})
	if err != nil {
		return err
	}

	if len(args) == 0 {
		return fmt.Errorf("tag reference is required")
	}
	tagRef := args[0]

	// Resolve the tag reference
	ref, err := repo.Reference(plumbing.ReferenceName(fmt.Sprintf("refs/tags/%s", tagRef)), true)
	if err != nil {
		return fmt.Errorf("error resolving tag reference: %w", err)
	}

	// Read the raw tag object bytes directly from the object store.
	// Verifying against the raw bytes (rather than bytes re-encoded through
	// go-git) is what git-core does and avoids trust-confusion attacks where
	// go-git's loose parser resolves a malformed tag differently than git-core.
	obj, err := repo.Storer.EncodedObject(plumbing.TagObject, ref.Hash())
	if err != nil {
		return fmt.Errorf("error reading tag object: %w", err)
	}
	r, err := obj.Reader()
	if err != nil {
		return err
	}
	defer r.Close() // nolint:errcheck

	t, err := git.SplitTag(r)
	if err != nil {
		return fmt.Errorf("error extracting tag signature: %w", err)
	}

	// Per the SHA-256 transition spec, the in-body PEM block is the
	// signature in the tag's current hash algorithm; gpgsig /
	// gpgsig-sha256 headers carry signatures over the alternate-algorithm
	// form. We verify the local-form signature.
	sig := t.InBody
	if sig == nil {
		return fmt.Errorf("tag has no in-body signature")
	}

	p, _ := pem.Decode(sig)
	if p == nil {
		return fmt.Errorf("%w: not a PEM block", git.ErrUnsupportedSignatureType)
	}
	if p.Type != "SIGNED MESSAGE" {
		return fmt.Errorf("%w: %q", git.ErrUnsupportedSignatureType, p.Type)
	}

	// Build certificate identities from flags.
	var identities []sgverify.CertificateIdentity
	if o.CertificateIdentity != "" || o.CertificateIdentityRegex != "" ||
		o.CertificateOIDCIssuer != "" || o.CertificateOIDCIssuerRegex != "" {
		id, err := sgverify.NewShortCertificateIdentity(
			o.CertificateOIDCIssuer,
			o.CertificateOIDCIssuerRegex,
			o.CertificateIdentity,
			o.CertificateIdentityRegex,
		)
		if err != nil {
			return fmt.Errorf("error building certificate identity: %w", err)
		}
		identities = append(identities, id)
	}

	v, err := gitsign.NewVerifier(o.Config, identities...)
	if err != nil {
		return err
	}
	summary, err := v.Verify(ctx, t.Payload, sig, true)
	if err != nil {
		return err
	}

	verify.PrintSummary(os.Stdout, summary)

	return nil
}

func New(cfg *config.Config) *cobra.Command {
	o := &options{Config: cfg}

	cmd := &cobra.Command{
		Use:          "verify-tag <tag>",
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		Short:        "Verify a tag",
		Long: `Verify a tag.

verify-tag verifies a tag against a set of certificate claims.
This should generally be used over git verify-tag, since verify-tag will
check the identity included in the signature's certificate.`,
		RunE: func(_ *cobra.Command, args []string) error {
			return o.Run(os.Stdout, args)
		},
	}
	o.AddFlags(cmd)

	return cmd
}
