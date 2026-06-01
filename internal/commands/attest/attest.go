// Copyright 2022 The Sigstore Authors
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

package attest

import (
	"context"
	"fmt"
	"os"
	"time"

	gogit "github.com/go-git/go-git/v5"
	attestlib "github.com/sigstore/gitsign/internal/attest"
	"github.com/sigstore/gitsign/internal/config"
	"github.com/sigstore/gitsign/internal/fulcio"
	gsigstore "github.com/sigstore/gitsign/internal/sigstore"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/spf13/cobra"
)

const (
	attCommitRef = "refs/attestations/commits"
	attTreeRef   = "refs/attestations/trees"

	FlagObjectTypeCommit = "commit"
	FlagObjectTypeTree   = "tree"
)

type options struct {
	Config *config.Config

	FlagObjectType      string
	FlagPath            string
	FlagAttestationType string
}

func (o *options) AddFlags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.FlagObjectType, "objtype", FlagObjectTypeCommit, "[commit | tree] - Git object type to attest")
	cmd.Flags().StringVarP(&o.FlagPath, "filepath", "f", "", "attestation filepath")
	cmd.Flags().StringVar(&o.FlagAttestationType, "type", "", `specify a predicate type URI`)
}

func (o *options) Run(ctx context.Context) error {
	repo, err := gogit.PlainOpen(".")
	if err != nil {
		return fmt.Errorf("error opening repo: %w", err)
	}

	head, err := repo.Head()
	if err != nil {
		return fmt.Errorf("error getting repository head: %w", err)
	}

	// If we're attaching the attestation to a tree, resolve the tree SHA.
	sha := head.Hash()
	refName := attCommitRef
	digestType := attestlib.DigestTypeCommit
	if o.FlagObjectType == FlagObjectTypeTree {
		commit, err := repo.CommitObject(head.Hash())
		if err != nil {
			return fmt.Errorf("error getting tree: %w", err)
		}
		sha = commit.TreeHash

		refName = attTreeRef
		digestType = attestlib.DigestTypeTree
	}

	// Resolve signing service URLs from SigningConfig (if available).
	sc := gsigstore.New(o.Config)
	signingCfg, _ := sc.SigningConfig()
	urls, err := gsigstore.ResolveURLs(o.Config, signingCfg)
	if err != nil {
		return fmt.Errorf("resolving service URLs: %w", err)
	}
	resolved := urls.ApplyTo(o.Config)

	// Obtain OIDC token using gitsign's configured providers.
	idf := fulcio.NewIdentityFactory(os.Stdin, os.Stderr)
	idToken, err := idf.GetIDToken(ctx, resolved)
	if err != nil {
		return fmt.Errorf("error getting OIDC token: %w", err)
	}

	keypair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		return fmt.Errorf("generating keypair: %w", err)
	}

	bundleOpts := sign.BundleOptions{
		Context: ctx,
		CertificateProvider: sign.NewFulcio(&sign.FulcioOptions{
			BaseURL: urls.FulcioURL,
			Timeout: 30 * time.Second,
			Retries: 1,
		}),
		CertificateProviderOptions: &sign.CertificateProviderOptions{
			IDToken: idToken,
		},
		TransparencyLogs: []sign.Transparency{
			sign.NewRekor(&sign.RekorOptions{
				BaseURL: urls.RekorURL,
				Timeout: 90 * time.Second,
				Retries: 1,
			}),
		},
	}
	if urls.TSAURL != "" {
		bundleOpts.TimestampAuthorities = []*sign.TimestampAuthority{
			sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{
				URL:     urls.TSAURL,
				Timeout: 30 * time.Second,
			}),
		}
	}

	signer := func(_ context.Context, content sign.Content) (*protobundle.Bundle, error) {
		return sign.Bundle(content, keypair, bundleOpts)
	}

	attestor := attestlib.NewAttestor(repo, signer, digestType)

	out, err := attestor.WriteFile(ctx, refName, sha, o.FlagPath, o.FlagAttestationType)
	if err != nil {
		return err
	}
	fmt.Println(out)

	return nil
}

func New(cfg *config.Config) *cobra.Command {
	o := &options{
		Config: cfg,
	}
	cmd := &cobra.Command{
		Use:   "attest",
		Short: "add attestations to Git objects",
		Args:  cobra.ArbitraryArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			ctx := context.Background()
			return o.Run(ctx)
		},
	}
	o.AddFlags(cmd)

	return cmd
}
