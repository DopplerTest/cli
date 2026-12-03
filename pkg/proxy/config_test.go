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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	agentproxy "github.com/DopplerTest/agent-proxy"
)

// Re-running the merge is a no-op, and a name already present is skipped whether its
// entry is commented or live.
func TestMergeBindingStubs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := ScaffoldPolicyFile(path, "deny"); err != nil {
		t.Fatal(err)
	}
	// The scaffolded bindings section is empty, so every name is new. The example in
	// the header comment sits outside the section and is not treated as a binding.
	added, err := MergeBindingStubs(path, []string{"TEST_PROXY", "DATABASE_URL"})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(added, []string{"TEST_PROXY", "DATABASE_URL"}) {
		t.Fatalf("added = %v, want [TEST_PROXY DATABASE_URL]", added)
	}
	// The stubs are commented, so nothing is bound yet.
	cfg, _, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Bindings) != 0 {
		t.Fatalf("merged stubs must be inactive, got %v", cfg.Bindings)
	}
	// Anchor on structure, not on comment wording: the stub must sit directly under the
	// bindings heading or another line of the block, never after the blank line that
	// separates the section from the next key's comment.
	data, _ := os.ReadFile(path)
	lines := strings.Split(string(data), "\n")
	stubAt := -1
	for i, l := range lines {
		if strings.HasPrefix(l, "  # TEST_PROXY:") {
			stubAt = i
		}
	}
	if stubAt <= 0 {
		t.Fatalf("stub not found\n%s", data)
	}
	prev := lines[stubAt-1]
	if prev != "bindings:" && !strings.HasPrefix(prev, "  ") {
		t.Fatalf("stub landed outside the bindings block, preceded by %q\n%s", prev, data)
	}

	// Idempotent.
	again, err := MergeBindingStubs(path, []string{"TEST_PROXY", "DATABASE_URL"})
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Fatalf("second merge should add nothing, added %v", again)
	}
}

// A live (uncommented) binding counts as present, so the merge leaves it alone.
func TestMergeBindingStubsSkipsLiveEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := ScaffoldPolicyFile(path, "deny"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	live := strings.Replace(string(data), "bindings:", "bindings:\n  TEST_PROXY:\n    - host: api.example.com", 1)
	if err := os.WriteFile(path, []byte(live), 0o644); err != nil {
		t.Fatal(err)
	}
	added, err := MergeBindingStubs(path, []string{"TEST_PROXY"})
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 {
		t.Fatalf("a live binding must be skipped, added %v", added)
	}
	cfg, _, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Bindings["TEST_PROXY"]) != 1 {
		t.Fatalf("the live binding was disturbed: %v", cfg.Bindings)
	}
}

// ENG-9723: the default passthrough list in proxy.yaml is a set of blind holes — no audit, no
// injection — so it must stay minimal. A third-party error sink (sentry.io) or
// telemetry (statsig.anthropic.com) must not be blind-tunneled: they work fine
// intercepted, and a Sentry DSN is a world-writable exfil endpoint.
func TestScaffoldedPassthroughDropsTelemetryHoles(t *testing.T) {
	cfg := NewState()
	banned := map[string]string{
		"sentry.io":             "a third-party, world-writable error sink",
		"statsig.anthropic.com": "telemetry",
	}
	for _, h := range cfg.Passthrough {
		if why, bad := banned[h]; bad {
			t.Errorf("passthrough must not blind-tunnel %q (%s) — it works intercepted", h, why)
		}
	}
	if !slices.Contains(cfg.Passthrough, "api.anthropic.com") {
		t.Error("api.anthropic.com must remain — the agent cannot function without its model API")
	}
}

func TestParsePassthroughList(t *testing.T) {
	cfg, err := parseProxyConfig([]byte("passthrough:\n  - a.com\n  - b.com\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Passthrough, []string{"a.com", "b.com"}) {
		t.Fatalf("passthrough = %v", cfg.Passthrough)
	}
}

func TestParseBindings(t *testing.T) {
	cfg, err := parseProxyConfig([]byte(`
bindings:
  GITHUB_TOKEN:
    - host: api.github.com
      paths: ["/repos/**"]
      methods: [GET]
  STRIPE_KEY:
    - host: api.stripe.com
unbound: trust-first-use
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Bindings) != 2 {
		t.Fatalf("bindings = %v", cfg.Bindings)
	}
	gh := cfg.Bindings["GITHUB_TOKEN"]
	if len(gh) != 1 || gh[0].Host != "api.github.com" || !slices.Equal(gh[0].Paths, []string{"/repos/**"}) || !slices.Equal(gh[0].Methods, []string{"GET"}) {
		t.Fatalf("GITHUB_TOKEN rules = %+v", gh)
	}
	if cfg.Unbound != "trust-first-use" {
		t.Fatalf("unbound = %q", cfg.Unbound)
	}
	if _, err := cfg.BindingResolver(); err != nil {
		t.Fatal(err)
	}
}

// With no bindings block at all, an unrecognizable secret is refused everywhere.
func TestBindingResolverDefaultsToDeny(t *testing.T) {
	r, err := (&ProxyConfig{}).BindingResolver()
	if err != nil {
		t.Fatal(err)
	}
	ok, why := r.Allowed(agentproxy.BindingRequest{
		Name:  "DB_PASSWORD",
		Value: "plain-database-password",
		Dest:  agentproxy.Destination{Host: "db.example.com:443", Path: "/", Method: "GET"},
	})
	if ok {
		t.Fatal("an undeclared secret must be refused by default")
	}
	if why == "" {
		t.Fatal("refusal should carry a reason")
	}
}

func TestBindingResolverRejectsUnknownPolicy(t *testing.T) {
	if _, err := (&ProxyConfig{Unbound: "maybe"}).BindingResolver(); err == nil {
		t.Fatal("an unknown unbound policy must be an error")
	}
}

func TestParseMethods(t *testing.T) {
	cfg, err := parseProxyConfig([]byte(`
methods:
  OAUTH_SECRET:
    kind: oauth2_client_credentials
    token_url: https://provider.example.com/oauth/token
    client_id: cid
    scopes: [read, write]
  AWS_SECRET_ACCESS_KEY:
    kind: aws_sigv4
    service: s3
    region: us-west-2
    access_key_id: AWS_ACCESS_KEY_ID
`))
	if err != nil {
		t.Fatal(err)
	}
	o := cfg.Methods["OAUTH_SECRET"]
	if o.Kind != "oauth2_client_credentials" || o.TokenURL != "https://provider.example.com/oauth/token" || o.ClientID != "cid" || !slices.Equal(o.Scopes, []string{"read", "write"}) {
		t.Fatalf("oauth method = %+v", o)
	}
	a := cfg.Methods["AWS_SECRET_ACCESS_KEY"]
	if a.Kind != "aws_sigv4" || a.Service != "s3" || a.Region != "us-west-2" || a.AccessKeyID != "AWS_ACCESS_KEY_ID" {
		t.Fatalf("sigv4 method = %+v", a)
	}
	// snake_case yaml maps cleanly to the agent-proxy method registry.
	m := cfg.MethodConfigs()
	if m["OAUTH_SECRET"].TokenURL != "https://provider.example.com/oauth/token" || m["AWS_SECRET_ACCESS_KEY"].AccessKeyID != "AWS_ACCESS_KEY_ID" {
		t.Fatalf("MethodConfigs mapping wrong: %+v", m)
	}
}

func TestMethodConfigsNilWhenEmpty(t *testing.T) {
	if got := (&ProxyConfig{}).MethodConfigs(); got != nil {
		t.Fatalf("expected nil methods when none declared, got %v", got)
	}
}

func TestParsePassByValue(t *testing.T) {
	cfg, err := parseProxyConfig([]byte("pass_by_value:\n  - MODEL_TOKEN\n  - OTHER\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.PassByValue, []string{"MODEL_TOKEN", "OTHER"}) {
		t.Fatalf("pass_by_value = %v", cfg.PassByValue)
	}
}

// A live bindings section added below the commented template is still a binding. The
// merge scans every section, so a name bound there is not re-added as a stub.
func TestMergeBindingStubsSeesLaterBindingsSection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := ScaffoldPolicyFile(path, "deny"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	// Drop the commented GITHUB_TOKEN example, then bind it for real further down.
	trimmed := string(data) + "\nbindings:\n  LATER_TOKEN:\n    - host: api.example.com\n"
	if err := os.WriteFile(path, []byte(trimmed), 0o644); err != nil {
		t.Fatal(err)
	}
	added, err := MergeBindingStubs(path, []string{"LATER_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 0 {
		t.Fatalf("a binding in a later section must be seen as present, added %v", added)
	}
}

// The example lives in the header comment, above the bindings section, so a stub sync
// never prunes it.
func TestScaffoldExampleSurvivesSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := ScaffoldPolicyFile(path, "deny"); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeBindingStubs(path, []string{"REAL_SECRET"}); err != nil {
		t.Fatal(err)
	}
	removed, err := PruneBindingStubs(path, []string{"REAL_SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 0 {
		t.Errorf("prune removed %v, want nothing", removed)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "EXAMPLE_TOKEN") {
		t.Errorf("the example must survive a sync\n%s", data)
	}
	if !strings.Contains(string(data), "  # REAL_SECRET:") {
		t.Errorf("the real stub should have been added\n%s", data)
	}
}

func TestBindingStubWritesLeaveThePolicyFilePrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("bindings:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := MergeBindingStubs(path, []string{"A_TOKEN"}); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("after adding stubs the mode is %o", info.Mode().Perm())
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := PruneBindingStubs(path, nil); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Fatalf("after removing stubs the mode is %o", info.Mode().Perm())
	}
}

func TestLoadPolicyFileRefusesAnUnknownKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("bindings:\n  GITHUB_TOKEN:\n    - host: api.github.com\n      path: [\"/repos/**\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPolicyFile(path); err == nil || !strings.Contains(err.Error(), "path") {
		t.Fatalf("LoadPolicyFile() error = %v, want the unknown key named", err)
	}
}

func TestLoadPolicyFileNamesTheKeysItIgnores(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := ScaffoldPolicyFile(path, "deny"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if err := os.WriteFile(path, append(data, []byte("listen_address: 0.0.0.0:1\nbinding_sync: false\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, ignored, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Unbound != "deny" || strings.Join(ignored, ",") != "binding_sync,listen_address" {
		t.Fatalf("unbound = %q, ignored = %v", cfg.Unbound, ignored)
	}
}

func TestLoadPolicyFileRefusesABadDenyEntry(t *testing.T) {
	for _, deny := range []string{
		"deny:\n  A_TOKEN:\n    - host: api.example.com/x\n      methods: []\n",
		"deny:\n  A_TOKEN:\n    - host: api.example.com\n      method: [GET]\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(deny), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadPolicyFile(path); err == nil {
			t.Errorf("LoadPolicyFile() loaded %q", deny)
		}
	}
}
