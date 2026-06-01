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

package verify

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"os"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/sigstore/gitsign/internal"
	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/gitsign/internal/gitsign"
	"github.com/sigstore/gitsign/pkg/git"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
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

	revision := "HEAD"
	if len(args) > 0 {
		revision = args[0]
	}

	h, err := repo.ResolveRevision(plumbing.Revision(revision))
	if err != nil {
		return fmt.Errorf("error resolving commit object: %w", err)
	}

	obj, err := repo.Storer.EncodedObject(plumbing.CommitObject, *h)
	if err != nil {
		return fmt.Errorf("error reading commit object: %w", err)
	}
	r, err := obj.Reader()
	if err != nil {
		return err
	}
	defer r.Close() // nolint:errcheck

	c, err := git.SplitCommit(r)
	if err != nil {
		return fmt.Errorf("error extracting commit signature: %w", err)
	}

	// Per the SHA-256 transition spec a commit can carry gpgsig (SHA-1
	// form), gpgsig-sha256 (SHA-256 form), or both. Prefer gpgsig — every
	// repo go-git can read today is SHA-1 form, so its gpgsig matches the
	// stripped Payload. gpgsig-sha256 is the fallback for SHA-256-only
	// signed commits.
	sig := c.Gpgsig
	if sig == nil {
		sig = c.GpgsigSha256
	}
	if sig == nil {
		return fmt.Errorf("commit has no gpgsig or gpgsig-sha256 signature")
	}

	p, _ := pem.Decode(sig)
	if p == nil {
		return fmt.Errorf("%w: not a PEM block", git.ErrUnsupportedSignatureType)
	}
	if p.Type != "SIGNED MESSAGE" {
		return fmt.Errorf("%w: %q", git.ErrUnsupportedSignatureType, p.Type)
	}

	// Build certificate identities from flags.
	var identities []verify.CertificateIdentity
	if o.CertificateIdentity != "" || o.CertificateIdentityRegex != "" ||
		o.CertificateOIDCIssuer != "" || o.CertificateOIDCIssuerRegex != "" {
		id, err := verify.NewShortCertificateIdentity(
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
	summary, err := v.Verify(ctx, c.Payload, sig, true)
	if err != nil {
		return err
	}

	PrintSummary(os.Stdout, summary)

	return nil
}

func PrintSummary(w io.Writer, summary *git.VerificationSummary) {
	fpr := internal.CertHexFingerprint(summary.Cert)

	if summary.LogEntry != nil && summary.LogEntry.LogIndex != nil {
		fmt.Fprintln(w, "tlog index:", *summary.LogEntry.LogIndex) // nolint:errcheck
	} else if summary.Result != nil && len(summary.Result.VerifiedTimestamps) > 0 {
		for _, ts := range summary.Result.VerifiedTimestamps {
			if ts.Type == "Tlog" {
				fmt.Fprintf(w, "tlog verified at: %s\n", ts.Timestamp) // nolint:errcheck
				break
			}
		}
	}

	fmt.Fprintf(w, "gitsign: Signature made using certificate ID 0x%s | %v\n", fpr, summary.Cert.Issuer) // nolint:errcheck

	// Extract issuer from Fulcio certificate extensions.
	extensions, err := certificate.ParseExtensions(summary.Cert.Extensions)
	issuer := ""
	if err == nil {
		issuer = extensions.Issuer
	}
	fmt.Fprintf(w, "gitsign: Good signature from %v(%s)\n", cryptoutils.GetSubjectAlternateNames(summary.Cert), issuer) // nolint:errcheck

	for _, c := range summary.Claims {
		fmt.Fprintf(w, "%s: %t\n", string(c.Key), c.Value) // nolint:errcheck
	}
}

func New(cfg *config.Config) *cobra.Command {
	o := &options{Config: cfg}

	cmd := &cobra.Command{
		Use:          "verify [commit]",
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		Short:        "Verify a commit",
		Long: `Verify a commit.

verify verifies a commit against a set of certificate claims.
This should generally be used over git verify-commit, since verify will
check the identity included in the signature's certificate.

If no revision is specified, HEAD is used.`,
		RunE: func(_ *cobra.Command, args []string) error {
			return o.Run(os.Stdout, args)
		},
	}
	o.AddFlags(cmd)

	return cmd
}
