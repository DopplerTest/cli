/*
Copyright © 2026 Doppler <support@doppler.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/DopplerHQ/cli/pkg/models"
	agentproxy "github.com/DopplerTest/agent-proxy"
)

// Doppler's description of the config is never handed to the proxy as a secret, so it
// is neither masked in the agent's environment nor guarded or redacted in traffic.
func TestDopplerMetadataIsNotASecret(t *testing.T) {
	for _, name := range []string{"DOPPLER_PROJECT", "DOPPLER_CONFIG", "DOPPLER_ENVIRONMENT"} {
		if !dopplerMetadata[name] {
			t.Errorf("%s should be left out of the proxy's secrets", name)
		}
	}
	for _, name := range []string{"GITHUB_TOKEN", "DOPPLER_TOKEN", "DOPPLER_CONFIG_DIR"} {
		if dopplerMetadata[name] {
			t.Errorf("%s is not Doppler's config metadata and must stay a secret", name)
		}
	}
}

// fakeSecretsAPI serves /v3/configs/config/secrets with secrets and records each
// request it saw.
type fakeSecretsAPI struct {
	mu       sync.Mutex
	secrets  map[string]string
	requests []*http.Request
}

func (f *fakeSecretsAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Clone(context.Background()))
	secrets := map[string]any{}
	for name, value := range f.secrets {
		v := value
		secrets[name] = map[string]any{"raw": v, "computed": v}
	}
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "secrets": secrets})
}

func (f *fakeSecretsAPI) last() *http.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests[len(f.requests)-1]
}

func TestSourceForConfigReadsWithTheConfigsServiceToken(t *testing.T) {
	useTempHome(t)
	api := &fakeSecretsAPI{secrets: map[string]string{
		"GITHUB_TOKEN": "ghp_real", "DOPPLER_PROJECT": "web", "DOPPLER_CONFIG": "dev", "BAD-NAME": "x",
	}}
	server := httptest.NewServer(api)
	defer server.Close()

	entry := ConfigEntry{ID: "cfg-1", Project: "old-name", Config: "dev"}
	if err := WriteFileAtomic(ConfigTokenPath(entry.ID), []byte("dp.st.dev.first\n")); err != nil {
		t.Fatal(err)
	}
	base := models.ScopedOptions{
		Token:          models.ScopedOption{Value: "dp.ct.login"},
		APIHost:        models.ScopedOption{Value: server.URL},
		EnclaveProject: models.ScopedOption{Value: "other"},
		EnclaveConfig:  models.ScopedOption{Value: "prd"},
	}
	src := SourceForConfig(entry, base)

	names, err := src.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	req := api.last()
	if got := req.Header.Get("Authorization"); got != "Bearer dp.st.dev.first" {
		t.Errorf("Authorization = %q, want the config's service token", got)
	}
	if p, c := req.URL.Query().Get("project"), req.URL.Query().Get("config"); p != "" || c != "" {
		t.Errorf("the request named project %q and config %q", p, c)
	}
	if len(names) != 1 || names[0] != "GITHUB_TOKEN" {
		t.Errorf("List() = %v, want only GITHUB_TOKEN", names)
	}
	if v, err := src.Fetch(context.Background(), agentproxy.SecretRef{Name: "GITHUB_TOKEN"}); err != nil || v != "ghp_real" {
		t.Errorf("Fetch() = %q, %v", v, err)
	}
	if p, c := src.Names(); p != "web" || c != "dev" {
		t.Errorf("Names() = %q, %q, want what Doppler reported", p, c)
	}

	if err := WriteFileAtomic(ConfigTokenPath(entry.ID), []byte("dp.st.dev.rotated\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := src.List(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := api.last().Header.Get("Authorization"); got != "Bearer dp.st.dev.rotated" {
		t.Errorf("after a rotation Authorization = %q", got)
	}
}

func TestSourceForConfigFailsALoadWithAnEmptyTokenFile(t *testing.T) {
	useTempHome(t)
	entry := ConfigEntry{ID: "cfg-1"}
	if err := WriteFileAtomic(ConfigTokenPath(entry.ID), []byte("\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := SourceForConfig(entry, models.ScopedOptions{}).List(context.Background()); err == nil {
		t.Fatal("List() with an empty token file succeeded")
	}
}
