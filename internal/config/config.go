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

package config

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unicode/utf8"
)

type RekorVerificationMode int

const (
	RekorVerificationOnline RekorVerificationMode = iota
	RekorVerificationOffline
)

var (
	// execFn is a function to get the raw git config.
	// Configurable to allow for overriding for testing.
	execFn = realExec
)

// Config represents configuration options for gitsign.
type Config struct {
	// Address of Fulcio server
	Fulcio string
	// Path to PEM encoded certificate root for Fulcio.
	FulcioRoot string

	// Address of Rekor server
	Rekor string
	// Rekor storage mode to operate in. One of [online, offline] (default: online)
	// online - Commit SHAs are stored in Rekor, requiring online verification for all commit objects.
	// offline - Hashed commit content is stored in Rekor, with Rekor attributes
	// necessary for offline verification being stored in the commit itself.
	// Note: online verification will be deprecated in favor of offline in the future.
	RekorMode string

	// OIDC client ID for application
	ClientID string
	// File containing the OIDC Client Secret
	clientSecretFile string

	// OIDC Redirect URL
	RedirectURL string
	// OIDC provider to be used to issue ID token
	Issuer string
	// Optional Connector ID to use when fetching Dex OIDC token.
	// See https://github.com/sigstore/sigstore/blob/c645ceb9d075499f3a4b3f183d3a6864640fa956/pkg/oauthflow/flow.go#L49-L53
	// for more details.
	ConnectorID string
	// TokenProviders select a OIDC token provider to use to fetch tokens. If not set, all providers are attempted.
	// See https://github.com/sigstore/cosign/tree/main/pkg/providers for more details.
	// Valid values are: [interactive, spiffe, google-workload-identity, google-impersonation, github-actions, filesystem, buildkite-agent]
	TokenProvider string

	// Timestamp Authority address to use to get a trusted timestamp
	TimestampURL string
	// Timestamp Authority PEM encoded cert(s) to use for verification.
	TimestampCert string

	// Path to a sigstore TrustedRoot JSON file for verification.
	// When set, this file is used instead of fetching from TUF.
	TrustedRoot string
	// Path to a sigstore SigningConfig JSON file for service URL discovery.
	// When set, Fulcio/Rekor/TSA URLs are resolved from this file
	// instead of using individually configured URLs.
	SigningConfig string
	// Base URL of a custom TUF mirror for fetching TrustedRoot and
	// SigningConfig. Used when file paths are not set.
	TUFMirror string

	// Path to log status output. Helpful for debugging when no TTY is available in the environment.
	LogPath string

	// Committer details
	CommitterName  string
	CommitterEmail string
	MatchCommitter bool

	// Autoclose specifies whether to close window after successful authentication
	Autoclose bool
	// AutocloseTimeout specifies the time to wait before closing the window
	AutocloseTimeout int

	// overrides tracks which fields were explicitly set via git config or
	// environment variables (as opposed to retaining their default value).
	overrides map[string]bool
}

// IsExplicitlySet reports whether the named config field was set by the
// user via git config or an environment variable.
func (o *Config) IsExplicitlySet(field string) bool {
	return o.overrides[field]
}

// CLientSecret retrieves the OIDC client secret from the file provided
func (o *Config) ClientSecret() (string, error) {
	if o.clientSecretFile != "" {
		clientSecretBytes, err := os.ReadFile(o.clientSecretFile)
		if err != nil {
			return "", fmt.Errorf("reading OIDC client secret: %w", err)
		}
		if !utf8.Valid(clientSecretBytes) {
			return "", fmt.Errorf("OIDC client secret in file %s not valid utf8", o.clientSecretFile)
		}
		clientSecretString := string(clientSecretBytes)
		clientSecretString = strings.TrimSpace(clientSecretString)
		return clientSecretString, nil
	}
	return "", nil
}

// Get fetches the gitsign config options for the repo in the current working
// directory.
func Get() (*Config, error) {
	r, err := execFn()
	if err != nil {
		return nil, fmt.Errorf("error reading config: %w", err)
	}
	cfg := parseConfig(r)

	// Start with default config
	out := &Config{
		Fulcio:   "https://fulcio.sigstore.dev",
		Rekor:    "https://rekor.sigstore.dev",
		ClientID: "sigstore",
		Issuer:   "https://oauth2.sigstore.dev/auth",
		// TODO: default to offline
		RekorMode:        "online",
		Autoclose:        true,
		AutocloseTimeout: 6,
		overrides:        make(map[string]bool),
	}

	// Get values from config file.
	applyGitOptions(out, cfg)

	// Get values from env vars.

	// Same as GITSIGN_FULCIO_ROOT, but using legacy cosign value for compatibility.
	// Long term we're likely going to be moving away from this.
	// See https://github.com/sigstore/sigstore/pull/759 for more discussion.
	out.setEnv("fulcioRoot", &out.FulcioRoot, "SIGSTORE_ROOT_FILE")

	// Check for common environment variables that could be shared with other
	// Sigstore tools. Gitsign envs should take precedence.
	for _, prefix := range []string{"SIGSTORE", "GITSIGN"} {
		out.setEnv("fulcio", &out.Fulcio, fmt.Sprintf("%s_FULCIO_URL", prefix))
		out.setEnv("fulcioRoot", &out.FulcioRoot, fmt.Sprintf("%s_FULCIO_ROOT", prefix))
		out.setEnv("rekor", &out.Rekor, fmt.Sprintf("%s_REKOR_URL", prefix))
		out.setEnv("clientID", &out.ClientID, fmt.Sprintf("%s_OIDC_CLIENT_ID", prefix))
		out.setEnv("clientSecretFile", &out.clientSecretFile, fmt.Sprintf("%s_OIDC_CLIENT_SECRET_FILE", prefix))
		out.setEnv("redirectURL", &out.RedirectURL, fmt.Sprintf("%s_OIDC_REDIRECT_URL", prefix))
		out.setEnv("issuer", &out.Issuer, fmt.Sprintf("%s_OIDC_ISSUER", prefix))
		out.setEnv("connectorID", &out.ConnectorID, fmt.Sprintf("%s_CONNECTOR_ID", prefix))
		out.setEnv("tokenProvider", &out.TokenProvider, fmt.Sprintf("%s_TOKEN_PROVIDER", prefix))
		out.setEnv("timestampURL", &out.TimestampURL, fmt.Sprintf("%s_TIMESTAMP_SERVER_URL", prefix))
		out.setEnv("timestampCert", &out.TimestampCert, fmt.Sprintf("%s_TIMESTAMP_CERT_CHAIN", prefix))
		out.setEnv("trustedRoot", &out.TrustedRoot, fmt.Sprintf("%s_TRUSTED_ROOT", prefix))
		out.setEnv("signingConfig", &out.SigningConfig, fmt.Sprintf("%s_SIGNING_CONFIG", prefix))
		out.setEnv("tufMirror", &out.TUFMirror, fmt.Sprintf("%s_TUF_MIRROR", prefix))
		out.Autoclose = envOrValue(fmt.Sprintf("%s_AUTOCLOSE", prefix), fmt.Sprintf("%t", out.Autoclose)) == "true"
		out.AutocloseTimeout, _ = strconv.Atoi(envOrValue(fmt.Sprintf("%s_AUTOCLOSE_TIMEOUT", prefix), fmt.Sprintf("%d", out.AutocloseTimeout)))
	}

	out.LogPath = envOrValue("GITSIGN_LOG", out.LogPath)
	out.RekorMode = envOrValue("GITSIGN_REKOR_MODE", out.RekorMode)

	return out, nil
}

// realExec forks out to the git binary to read the git config.
// We do this as a hack since go-git has issues parsing global configs
// for custom fields (https://github.com/go-git/go-git/issues/508) and
// doesn't support deprecated subsection syntaxes
// (https://github.com/sigstore/gitsign/issues/142).
func realExec() (io.Reader, error) {
	cmd := exec.Command("git", "config", "--get-regexp", `.*`)
	stdout := new(bytes.Buffer)
	stderr := new(bytes.Buffer)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if cmd.ProcessState.ExitCode() == 1 && stderr.Len() == 0 {
			// git config returning exit code 1 with no stderr message can
			// happen if there are no gitsign related configs set. Treat this
			// like an non-error / empty config.
			return stdout, nil
		}
		return nil, fmt.Errorf("%w: %s", err, stderr)
	}
	return stdout, nil
}

func parseConfig(r io.Reader) map[string]string {
	out := map[string]string{}

	s := bufio.NewScanner(r)
	for s.Scan() {
		raw := s.Text()
		data := strings.Split(raw, " ")
		if len(data) < 2 {
			continue
		}
		out[data[0]] = strings.Join(data[1:], " ")
	}
	return out
}

func applyGitOptions(out *Config, cfg map[string]string) {
	for k, v := range cfg {
		switch {
		case strings.EqualFold(k, "user.name"):
			out.CommitterName = v
		case strings.EqualFold(k, "user.email"):
			out.CommitterEmail = v
		case strings.EqualFold(k, "gitsign.fulcio"):
			out.Fulcio = v
			out.overrides["fulcio"] = true
		case strings.EqualFold(k, "gitsign.fulcioRoot"):
			out.FulcioRoot = v
			out.overrides["fulcioRoot"] = true
		case strings.EqualFold(k, "gitsign.rekor"):
			out.Rekor = v
			out.overrides["rekor"] = true
		case strings.EqualFold(k, "gitsign.rekorMode"):
			out.RekorMode = v
		case strings.EqualFold(k, "gitsign.clientID"):
			out.ClientID = v
			out.overrides["clientID"] = true
		case strings.EqualFold(k, "gitsign.clientSecretFile"):
			out.clientSecretFile = v
		case strings.EqualFold(k, "gitsign.redirectURL"):
			out.RedirectURL = v
		case strings.EqualFold(k, "gitsign.issuer"):
			out.Issuer = v
			out.overrides["issuer"] = true
		case strings.EqualFold(k, "gitsign.logPath"):
			out.LogPath = v
		case strings.EqualFold(k, "gitsign.connectorID"):
			out.ConnectorID = v
		case strings.EqualFold(k, "gitsign.tokenProvider"):
			out.TokenProvider = v
		case strings.EqualFold(k, "gitsign.timestampServerURL"):
			out.TimestampURL = v
			out.overrides["timestampURL"] = true
		case strings.EqualFold(k, "gitsign.timestampCertChain"):
			out.TimestampCert = v
		case strings.EqualFold(k, "gitsign.trustedRoot"):
			out.TrustedRoot = v
		case strings.EqualFold(k, "gitsign.signingConfig"):
			out.SigningConfig = v
		case strings.EqualFold(k, "gitsign.tufMirror"):
			out.TUFMirror = v
		case strings.EqualFold(k, "gitsign.matchCommitter"):
			out.MatchCommitter = strings.EqualFold(v, "true")
		case strings.EqualFold(k, "gitsign.autoclose"):
			out.Autoclose = strings.EqualFold(v, "true")
		case strings.EqualFold(k, "gitsign.autocloseTimeout"):
			if i, err := strconv.Atoi(v); err == nil && i > 0 {
				out.AutocloseTimeout = i
			} else {
				log.Printf("invalid gitsign.autocloseTimeout value %q, defaulting to 6", v)
				out.AutocloseTimeout = 6
			}
		}
	}
}

// setEnv sets *dst from the environment variable env if present, and marks
// the field as explicitly set in the overrides map.
func (o *Config) setEnv(field string, dst *string, env string) {
	if v, ok := os.LookupEnv(env); ok {
		*dst = v
		o.overrides[field] = true
	}
}

func envOrValue(env, value string) string {
	// Only override values if the environment variable is set.
	if v, ok := os.LookupEnv(env); ok {
		return v
	}
	return value
}
