/*
Copyright © 2026 Doppler <support@doppler.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

	http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package proxy

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"

	"github.com/DopplerHQ/cli/pkg/controllers"
	"github.com/DopplerHQ/cli/pkg/models"
	agentproxy "github.com/DopplerTest/agent-proxy"
)

// dopplerSource is the real SecretSource: it reads the configured project/config
// from Doppler using the CLI's existing auth + API client — the same path
// `doppler run` uses. Every List fetches the config's secrets and serves the
// following Fetch calls from that snapshot, which is the shape RefreshingSource
// drives on each TTL.
type dopplerSource struct {
	config models.ScopedOptions
	// tokenPath, when set, is the file the config's service token is read from on
	// every load, in place of the token in config.
	tokenPath string

	// leftOut, when set, is handed the secret names each load leaves out because they
	// are not valid variable names.
	leftOut func(names []string)

	mu      sync.Mutex
	secrets map[string]string
	project string
	name    string
}

// ConfigSource is the secret source for one config added to the proxy.
type ConfigSource interface {
	agentproxy.SecretSource
	// Names are the project and config names Doppler reported on the last load.
	Names() (project, config string)
}

// SourceForConfig reads entry's secrets with its own service token, which it reads
// from disk on every load, so a rotated token is used without a restart. It sends no
// project or config name, since the token picks the config, and so a rename in Doppler
// does not break reads. base supplies the API host and the TLS setting.
func SourceForConfig(entry ConfigEntry, base models.ScopedOptions) ConfigSource {
	return sourceForConfig(entry, base, nil)
}

// sourceForConfig is SourceForConfig with leftOut handed the secret names each load
// leaves out because they are not valid variable names.
func sourceForConfig(entry ConfigEntry, base models.ScopedOptions, leftOut func(names []string)) *dopplerSource {
	return &dopplerSource{config: base, tokenPath: ConfigTokenPath(entry.ID), leftOut: leftOut}
}

func (s *dopplerSource) Names() (string, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.project, s.name
}

// dopplerMetadata are the names Doppler adds to every config to describe it. They are
// labels, not credentials: masking them gave the agent useless placeholders, and their
// values (a project slug, "dev") turn up in ordinary traffic, where guarding them
// refused requests and redacting them rewrote downloads.
var dopplerMetadata = map[string]bool{
	"DOPPLER_PROJECT":     true,
	"DOPPLER_CONFIG":      true,
	"DOPPLER_ENVIRONMENT": true,
}

// load fetches the config's secrets and replaces the snapshot.
func (s *dopplerSource) load(ctx context.Context) (map[string]string, error) {
	opts := s.config
	if s.tokenPath != "" {
		token, err := os.ReadFile(s.tokenPath)
		if err != nil {
			return nil, fmt.Errorf("unable to read the config's service token: %w", err)
		}
		opts.Token.Value = strings.TrimSpace(string(token))
		// GetSecrets exits the process on an empty token, which would stop the proxy.
		if opts.Token.Value == "" {
			return nil, fmt.Errorf("the config's service token file %s is empty", s.tokenPath)
		}
		opts.EnclaveProject.Value = ""
		opts.EnclaveConfig.Value = ""
	}
	computed, err := controllers.GetSecretsContext(ctx, opts)
	if !err.IsNil() {
		return nil, err.Unwrap()
	}
	m := make(map[string]string, len(computed))
	var project, name string
	var invalid []string
	for key, cs := range computed {
		if cs.ComputedValue == nil {
			continue
		}
		switch {
		case key == "DOPPLER_PROJECT":
			project = *cs.ComputedValue
		case key == "DOPPLER_CONFIG":
			name = *cs.ComputedValue
		}
		// A name that is not a valid variable name could not reach the agent's
		// environment, and would not be safe to write into a policy file.
		switch {
		case !ValidSecretName(key):
			invalid = append(invalid, key)
		case !dopplerMetadata[key]:
			m[key] = *cs.ComputedValue
		}
	}
	s.mu.Lock()
	s.secrets = m
	s.project, s.name = project, name
	s.mu.Unlock()
	if s.leftOut != nil && len(invalid) > 0 {
		sort.Strings(invalid)
		s.leftOut(invalid)
	}
	return m, nil
}

func (s *dopplerSource) List(ctx context.Context) ([]string, error) {
	m, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

func (s *dopplerSource) Fetch(ctx context.Context, ref agentproxy.SecretRef) (string, error) {
	s.mu.Lock()
	m := s.secrets
	s.mu.Unlock()
	if m == nil {
		var err error
		if m, err = s.load(ctx); err != nil {
			return "", err
		}
	}
	value, ok := m[ref.Name]
	if !ok {
		return "", fmt.Errorf("secret %q not found in the configured Doppler config", ref.Name)
	}
	return value, nil
}
