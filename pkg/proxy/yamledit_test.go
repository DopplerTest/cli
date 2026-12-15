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
	"errors"
	agentproxy "github.com/DopplerTest/agent-proxy"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSetStateSettingKeepsTheRestOfTheFile(t *testing.T) {
	useTempHome(t)
	original := "# my proxy\nversion: 1\nlisten_address: 127.0.0.1:14322 # local only\npassthrough:\n  - api.anthropic.com\nprotocol_upgrades: tunnel\n"
	if err := WriteFileAtomic(StatePath(), []byte(original)); err != nil {
		t.Fatal(err)
	}
	for _, kv := range [][2]string{{"default_unbound", "trust-first-use"}, {"passthrough", "api.anthropic.com, claude.ai"}, {"listen_address", "127.0.0.1:15000"}} {
		if err := SetStateSetting(kv[0], kv[1]); err != nil {
			t.Fatalf("SetStateSetting(%s): %v", kv[0], err)
		}
	}
	data, _ := os.ReadFile(StatePath())
	for _, want := range []string{"# my proxy", "# local only", "protocol_upgrades: tunnel", "listen_address: 127.0.0.1:15000"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("proxy.yaml lost %q:\n%s", want, data)
		}
	}
	s, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if s.DefaultUnbound != "trust-first-use" || strings.Join(s.Passthrough, ",") != "api.anthropic.com,claude.ai" {
		t.Fatalf("state = %+v", s)
	}
	if info, _ := os.Stat(StatePath()); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}

func TestSetStateSettingRefusesWhatItCannotRead(t *testing.T) {
	useTempHome(t)
	for _, kv := range [][2]string{
		{"default_unbound", "allow"}, {"listen_address", "14322"}, {"listen_address", "127.0.0.1:abc"},
		{"listen_address", "127.0.0.1:99999"}, {"passthrough", "https://claude.ai"}, {"global_link", "lnk_00000000"},
	} {
		if err := SetStateSetting(kv[0], kv[1]); err == nil {
			t.Errorf("SetStateSetting(%s, %s) succeeded", kv[0], kv[1])
		}
	}
}

// policyWithEverything is a policy file with comments, an ignored key and a method,

// which every edit must keep.

const policyWithEverything = `# What the proxy may do with this config's secrets.
bindings:
  # GITHUB_TOKEN:
  OTHER:
    - host: api.other.com
unbound: deny # the default
binding_sync: false
methods:
  AWS_SECRET_ACCESS_KEY:
    kind: aws_sigv4
    region: us-west-2
    access_key_id: AWS_ACCESS_KEY_ID
`

func policyFixture(t *testing.T) string {
	t.Helper()
	useTempHome(t)
	state := NewState()
	state.Configs = []ConfigEntry{testConfig("cfg-1", "web", "dev")}
	if err := SaveState(state); err != nil {
		t.Fatal(err)
	}
	path := ConfigPolicyPath("cfg-1")
	if err := WriteFileAtomic(path, []byte(policyWithEverything)); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertKept(t *testing.T, path string) {
	t.Helper()
	data, _ := os.ReadFile(path)
	for _, want := range []string{"# What the proxy may do", "# the default", "binding_sync: false", "kind: aws_sigv4", "region: us-west-2", "api.other.com"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the policy file lost %q:\n%s", want, data)
		}
	}
}

func TestAddAndRemoveBindingRule(t *testing.T) {
	path := policyFixture(t)
	rule := agentproxy.Rule{Host: "api.github.com", Paths: []string{"/repos/**"}, Methods: []string{"GET"}}
	for i := 0; i < 2; i++ {
		if _, err := AddBindingRule("cfg-1", "GITHUB_TOKEN", rule); err != nil {
			t.Fatal(err)
		}
	}
	cfg, _, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Bindings["GITHUB_TOKEN"]; len(got) != 1 || got[0].Host != "api.github.com" || got[0].Paths[0] != "/repos/**" {
		t.Fatalf("GITHUB_TOKEN rules = %+v", got)
	}
	assertKept(t, path)

	if err := RemoveBindingRule("cfg-1", "GITHUB_TOKEN", agentproxy.Rule{Host: "api.github.com", Methods: []string{"get"}, Paths: []string{"/repos/**"}}); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ = LoadPolicyFile(path)
	if _, ok := cfg.Bindings["GITHUB_TOKEN"]; ok {
		t.Fatalf("GITHUB_TOKEN still has rules: %+v", cfg.Bindings)
	}
	if err := RemoveBindingRule("cfg-1", "GITHUB_TOKEN", rule); err != ErrNoSuchRule {
		t.Fatalf("removing a rule that is gone: %v", err)
	}
	assertKept(t, path)

	// The stub sync still reads a file these edits wrote.
	if added, err := MergeBindingStubs(path, []string{"NEW_TOKEN"}); err != nil || len(added) != 1 {
		t.Fatalf("MergeBindingStubs() = %v, %v", added, err)
	}
	if _, _, err := LoadPolicyFile(path); err != nil {
		data, _ := os.ReadFile(path)
		t.Fatalf("after the stub sync: %v\n%s", err, data)
	}
}

func TestAddBindingRuleRefusesABadSecretOrHost(t *testing.T) {
	policyFixture(t)
	for _, c := range []struct{ secret, host string }{{"A-B", "api.x.com"}, {"A", ""}, {"A", "https://api.x.com"}, {"A", "api.x.com/path"}} {
		if _, err := AddBindingRule("cfg-1", c.secret, agentproxy.Rule{Host: c.host}); err == nil {
			t.Errorf("AddBindingRule(%q, %q) succeeded", c.secret, c.host)
		}
	}
}

func TestAPolicyEditForARemovedConfigMakesNoFile(t *testing.T) {
	useTempHome(t)
	_, err := AddBindingRule("cfg-gone", "A_TOKEN", agentproxy.Rule{Host: "api.example.com"})
	if !errors.Is(err, ErrConfigNotAdded) {
		t.Fatalf("AddBindingRule() for a config not added = %v", err)
	}
	if _, err := os.Stat(ConfigPolicyPath("cfg-gone")); !os.IsNotExist(err) {
		t.Fatalf("a policy file was made for a removed config: %v", err)
	}
}

func TestSetPolicyValue(t *testing.T) {
	path := policyFixture(t)
	for _, kv := range [][2]string{
		{"unbound", "trust-first-use"},
		{"pass_by_value", "MODEL_KEY, OTHER"},
		{"method.CLIENT_SECRET", `{"kind":"oauth2_client_credentials","token_url":"https://auth.example.com/token","client_id":"abc","scopes":["read"]}`},
	} {
		if err := SetPolicyValue("cfg-1", kv[0], kv[1]); err != nil {
			t.Fatalf("SetPolicyValue(%s): %v", kv[0], err)
		}
	}
	cfg, _, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Unbound != "trust-first-use" || strings.Join(cfg.PassByValue, ",") != "MODEL_KEY,OTHER" ||
		cfg.Methods["CLIENT_SECRET"].ClientID != "abc" || cfg.Methods["AWS_SECRET_ACCESS_KEY"].Region != "us-west-2" {
		t.Fatalf("policy = %+v", cfg)
	}
	assertKept(t, path)

	if err := SetPolicyValue("cfg-1", "method.CLIENT_SECRET", ""); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ = LoadPolicyFile(path)
	if _, ok := cfg.Methods["CLIENT_SECRET"]; ok {
		t.Fatal("the method was not removed")
	}
	for _, kv := range [][2]string{{"unbound", "allow"}, {"pass_by_value", "A-B"}, {"method.X", `{"kind":"x","tokenurl":"y"}`}, {"listen_address", "x"}} {
		if err := SetPolicyValue("cfg-1", kv[0], kv[1]); err == nil {
			t.Errorf("SetPolicyValue(%s, %s) succeeded", kv[0], kv[1])
		}
	}
	assertKept(t, path)
}

func TestAddAndRemoveGrant(t *testing.T) {
	path := policyFixture(t)
	standing := agentproxy.Rule{Host: "api.vercel.com"}
	if _, err := AddBindingRule("cfg-1", "VERCEL_TOKEN", standing); err != nil {
		t.Fatal(err)
	}
	grant := agentproxy.Rule{Host: "api.vercel.com", Methods: []string{"POST"}, Once: true,
		Expires: time.Date(2026, 12, 1, 18, 10, 0, 0, time.UTC), Grant: "g_0001", Run: "r_1f2e3d4c", Link: "lnk_00000001"}
	if _, err := AddGrant("cfg-1", "VERCEL_TOKEN", grant); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rules := cfg.Bindings["VERCEL_TOKEN"]
	if len(rules) != 2 || !rules[1].Once || rules[1].Grant != "g_0001" || rules[1].Run != "r_1f2e3d4c" || rules[1].Link != "lnk_00000001" || !rules[1].Expires.Equal(grant.Expires) {
		t.Fatalf("VERCEL_TOKEN rules = %+v", rules)
	}
	// Removing the standing rule leaves the grant, and the other way round.
	if err := RemoveGrant("cfg-1", "g_0001"); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ = LoadPolicyFile(path)
	if rules := cfg.Bindings["VERCEL_TOKEN"]; len(rules) != 1 || rules[0].Once {
		t.Fatalf("after removing the grant: %+v", rules)
	}
	if err := RemoveGrant("cfg-1", "g_0001"); err != ErrNoSuchRule {
		t.Fatalf("removing a grant that is gone: %v", err)
	}
	if _, err := AddGrant("cfg-1", "VERCEL_TOKEN", grant); err != nil {
		t.Fatal(err)
	}
	again := grant
	again.Run = "r_99999999"
	if _, err := AddGrant("cfg-1", "VERCEL_TOKEN", again); err == nil {
		t.Fatal("a second grant with the same ID was taken")
	}
	if err := RemoveGrant("cfg-1", "g_0001"); err != nil {
		t.Fatal(err)
	}
	if _, err := AddGrant("cfg-1", "VERCEL_TOKEN", agentproxy.Rule{Host: "api.vercel.com", Once: true}); err == nil {
		t.Fatal("a grant with no expiry, grant ID or run was added")
	}
	// The proxy never matches a grant with no link, so one is not written.
	noLink := grant
	noLink.Link = ""
	if _, err := AddGrant("cfg-1", "VERCEL_TOKEN", noLink); err == nil {
		t.Fatal("a grant with no link was added")
	}
	assertKept(t, path)
}

func TestAddGrantKeepsALiveGrantLikeIt(t *testing.T) {
	path := policyFixture(t)
	grants := func() []agentproxy.Rule {
		t.Helper()
		cfg, _, err := LoadPolicyFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return slices.DeleteFunc(cfg.Bindings["VERCEL_TOKEN"], func(r agentproxy.Rule) bool { return !r.Once })
	}
	add := func(id string, expires time.Time, change func(*agentproxy.Rule)) agentproxy.Rule {
		t.Helper()
		rule := agentproxy.Rule{Host: "api.vercel.com", Paths: []string{"/v1/**", "/v2/**"}, Methods: []string{"POST", "PUT"}, Once: true,
			Expires: expires.UTC().Truncate(time.Second), Grant: id, Run: "r_00000001", Link: "lnk_00000001"}
		if change != nil {
			change(&rule)
		}
		got, err := AddGrant("cfg-1", "VERCEL_TOKEN", rule)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	first := add("g_0001", time.Now().Add(time.Minute), nil)
	if first.Grant != "g_0001" {
		t.Fatalf("the first grant is %+v", first)
	}
	// The same grant asked for again, with its methods and paths in another order and
	// a later expiry, is the first one, unchanged.
	again := add("g_0002", time.Now().Add(time.Hour), func(r *agentproxy.Rule) {
		r.Methods, r.Paths = []string{"put", "POST"}, []string{"/v2/**", "/v1/**"}
	})
	if again.Grant != "g_0001" || !again.Expires.Equal(first.Expires) {
		t.Fatalf("asked again, AddGrant returned %+v, want g_0001 until %s", again, first.Expires)
	}
	if got := grants(); len(got) != 1 || got[0].Grant != "g_0001" || !got[0].Expires.Equal(first.Expires) {
		t.Fatalf("grants after asking again: %+v", got)
	}

	// A grant that differs in methods, paths, host, link or run is another grant.
	for i, change := range []func(*agentproxy.Rule){
		func(r *agentproxy.Rule) { r.Methods = []string{"POST"} },
		func(r *agentproxy.Rule) { r.Paths = nil },
		func(r *agentproxy.Rule) { r.Host = "api.other.com" },
		func(r *agentproxy.Rule) { r.Link = "lnk_00000002" },
		func(r *agentproxy.Rule) { r.Run = "r_00000002" },
	} {
		id := "g_01" + string(rune('0'+i))
		if got := add(id, time.Now().Add(time.Minute), change); got.Grant != id {
			t.Errorf("change %d: AddGrant returned %s, want the new %s", i, got.Grant, id)
		}
	}
	if got := grants(); len(got) != 6 {
		t.Fatalf("%d grants after five that differ, want 6: %+v", len(got), got)
	}

	// Once the proxy of the grant's run reports it ended, the same grant is a new one.
	// A grant_ended of another run, or another event of its run, ends nothing.
	events := `{"v":1,"seq":1,"run":"r_00000002","type":"grant_ended","grant":"g_0001"}` + "\n" +
		`{"v":1,"seq":2,"run":"r_00000001","type":"grant_consumed","grant":"g_0001"}` + "\n"
	if err := WriteFileAtomic(EventsPath(), []byte(events)); err != nil {
		t.Fatal(err)
	}
	if got := add("g_0003", time.Now().Add(time.Minute), nil); got.Grant != "g_0001" {
		t.Fatalf("with no grant_ended of its run, AddGrant returned %s, want g_0001", got.Grant)
	}
	events += `{"v":1,"seq":3,"run":"r_00000001","type":"grant_ended","reason":"used","grant":"g_0001"}` + "\n"
	if err := WriteFileAtomic(EventsPath(), []byte(events)); err != nil {
		t.Fatal(err)
	}
	if got := add("g_0004", time.Now().Add(time.Minute), nil); got.Grant != "g_0004" {
		t.Fatalf("after g_0001 ended, AddGrant returned %s, want the new g_0004", got.Grant)
	}

	// A grant whose time is up is not taken for a live one.
	if err := RemoveGrant("cfg-1", "g_0004"); err != nil {
		t.Fatal(err)
	}
	if err := RemoveGrant("cfg-1", "g_0001"); err != nil {
		t.Fatal(err)
	}
	add("g_0005", time.Now().Add(-time.Second), nil)
	if got := add("g_0006", time.Now().Add(time.Minute), nil); got.Grant != "g_0006" {
		t.Fatalf("after g_0005 lapsed, AddGrant returned %s, want the new g_0006", got.Grant)
	}
	assertKept(t, path)
}

func TestRemoveBindingRuleLeavesAGrantForTheSameHost(t *testing.T) {
	path := policyFixture(t)
	standing := agentproxy.Rule{Host: "api.vercel.com"}
	grant := agentproxy.Rule{Host: "api.vercel.com", Once: true, Expires: time.Now().Add(time.Minute), Grant: "g_0002", Run: "r_00000001", Link: "lnk_00000001"}
	if _, err := AddBindingRule("cfg-1", "VERCEL_TOKEN", standing); err != nil {
		t.Fatal(err)
	}
	if _, err := AddGrant("cfg-1", "VERCEL_TOKEN", grant); err != nil {
		t.Fatal(err)
	}
	if err := RemoveBindingRule("cfg-1", "VERCEL_TOKEN", standing); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ := LoadPolicyFile(path)
	if rules := cfg.Bindings["VERCEL_TOKEN"]; len(rules) != 1 || rules[0].Grant != "g_0002" {
		t.Fatalf("after removing the standing rule: %+v", rules)
	}
}

func TestAddAndRemoveDenial(t *testing.T) {
	path := policyFixture(t)
	deny := func(host string, methods ...string) {
		t.Helper()
		if err := AddDenial("cfg-1", "GITHUB_TOKEN", agentproxy.Denial{Host: host, Methods: methods}); err != nil {
			t.Fatal(err)
		}
	}
	entries := func() []agentproxy.Denial {
		t.Helper()
		cfg, _, err := LoadPolicyFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Deny["GITHUB_TOKEN"]
	}
	deny("paste.example.com", "post")
	deny("Paste.Example.com", "PUT", "POST")
	deny("*.evil.example", "GET")
	deny("*.evil.example")
	deny("*.evil.example", "DELETE")
	got := entries()
	if len(got) != 2 || got[0].Host != "paste.example.com" || !slices.Equal(got[0].Methods, []string{"POST", "PUT"}) ||
		got[1].Host != "*.evil.example" || len(got[1].Methods) != 0 {
		t.Fatalf("deny list = %+v", got)
	}
	assertKept(t, path)
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "methods: []") {
		t.Fatalf("an entry for every method does not say so:\n%s", data)
	}

	if err := RemoveDenial("cfg-1", "GITHUB_TOKEN", agentproxy.Denial{Host: "*.evil.example", Methods: []string{"GET"}}); err != ErrAllMethodsDenied {
		t.Fatalf("taking one method off an entry for every method: %v", err)
	}
	if err := RemoveDenial("cfg-1", "GITHUB_TOKEN", agentproxy.Denial{Host: "paste.example.com", Methods: []string{"GET"}}); err != ErrNoSuchRule {
		t.Fatalf("taking off a method the entry does not have: %v", err)
	}
	if err := RemoveDenial("cfg-1", "GITHUB_TOKEN", agentproxy.Denial{Host: "paste.example.com", Methods: []string{"put"}}); err != nil {
		t.Fatal(err)
	}
	if got := entries(); len(got) != 2 || !slices.Equal(got[0].Methods, []string{"POST"}) {
		t.Fatalf("after taking PUT off: %+v", got)
	}
	for _, host := range []string{"paste.example.com", "*.evil.example"} {
		if err := RemoveDenial("cfg-1", "GITHUB_TOKEN", agentproxy.Denial{Host: host}); err != nil {
			t.Fatal(err)
		}
	}
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), "deny:") {
		t.Fatalf("an empty deny list stays in the file:\n%s", data)
	}
	if err := RemoveDenial("cfg-1", "GITHUB_TOKEN", agentproxy.Denial{Host: "paste.example.com"}); err != ErrNoSuchRule {
		t.Fatalf("removing an entry that is gone: %v", err)
	}
	if err := AddDenial("cfg-1", "GITHUB_TOKEN", agentproxy.Denial{Host: "paste.example.com:443"}); err == nil {
		t.Fatal("a host with a port was denied")
	}
	assertKept(t, path)
}

// Adding a rule takes what it allows off the secret's deny list in the same write, and
// says what it took off.
func TestAddBindingRuleTakesWhatItAllowsOffTheDenyList(t *testing.T) {
	path := policyFixture(t)
	for _, e := range []agentproxy.Denial{
		{Host: "api.vercel.com", Methods: []string{"POST", "DELETE"}},
		{Host: "paste.example.com"},
	} {
		if err := AddDenial("cfg-1", "VERCEL_TOKEN", e); err != nil {
			t.Fatal(err)
		}
	}
	if err := AddDenial("cfg-1", "OTHER_TOKEN", agentproxy.Denial{Host: "api.vercel.com"}); err != nil {
		t.Fatal(err)
	}

	cleared, err := AddBindingRule("cfg-1", "VERCEL_TOKEN", agentproxy.Rule{Host: "api.vercel.com", Methods: []string{"POST"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cleared) != 1 || cleared[0].Host != "api.vercel.com" || !slices.Equal(cleared[0].Methods, []string{"POST"}) {
		t.Fatalf("cleared = %+v", cleared)
	}
	cfg, _, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Deny["VERCEL_TOKEN"]; len(got) != 2 || !slices.Equal(got[0].Methods, []string{"DELETE"}) || got[1].Host != "paste.example.com" {
		t.Fatalf("VERCEL_TOKEN deny list = %+v", got)
	}
	if got := cfg.Deny["OTHER_TOKEN"]; len(got) != 1 {
		t.Fatalf("another secret's deny list changed: %+v", got)
	}

	if cleared, err = AddBindingRule("cfg-1", "VERCEL_TOKEN", agentproxy.Rule{Host: "*.vercel.com"}); err != nil || len(cleared) != 1 {
		t.Fatalf("a wildcard rule cleared %+v: %v", cleared, err)
	}
	cfg, _, _ = LoadPolicyFile(path)
	if got := cfg.Deny["VERCEL_TOKEN"]; len(got) != 1 || got[0].Host != "paste.example.com" {
		t.Fatalf("after the wildcard rule: %+v", got)
	}

	// The stub sync still reads a file with a deny list.
	if added, err := MergeBindingStubs(path, []string{"NEW_TOKEN"}); err != nil || len(added) != 1 {
		t.Fatalf("MergeBindingStubs() = %v, %v", added, err)
	}
	if cfg, _, err = LoadPolicyFile(path); err != nil || len(cfg.Deny["VERCEL_TOKEN"]) != 1 {
		data, _ := os.ReadFile(path)
		t.Fatalf("after the stub sync: %v\n%s", err, data)
	}
	assertKept(t, path)
}

// A hand edit can leave two entries for one host. The edits read them as one, so what
// they print and what they leave in the file agree, and an entry's comment is kept.
func TestDenyEditsReadEntriesForOneHostAsOne(t *testing.T) {
	path := policyFixture(t)
	data, _ := os.ReadFile(path)
	data = append(data, []byte(`deny:
  GITHUB_TOKEN:
    - host: paste.example.com
      methods: [get, POST]
    - host: Paste.example.com
      methods: [PUT]
    # the user denied this one in the app
    - host: other.example.com
      methods: []
`)...)
	if err := WriteFileAtomic(path, data); err != nil {
		t.Fatal(err)
	}
	cleared, err := AddBindingRule("cfg-1", "GITHUB_TOKEN", agentproxy.Rule{Host: "paste.example.com", Methods: []string{"POST"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(cleared) != 1 || !slices.Equal(cleared[0].Methods, []string{"POST"}) {
		t.Fatalf("cleared = %+v", cleared)
	}
	cfg, _, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Deny["GITHUB_TOKEN"]; len(got) != 2 || got[0].Host != "paste.example.com" || !slices.Equal(got[0].Methods, []string{"GET", "PUT"}) {
		t.Fatalf("deny list = %+v", got)
	}
	if err := RemoveDenial("cfg-1", "GITHUB_TOKEN", agentproxy.Denial{Host: "PASTE.example.com"}); err != nil {
		t.Fatal(err)
	}
	cfg, _, _ = LoadPolicyFile(path)
	if got := cfg.Deny["GITHUB_TOKEN"]; len(got) != 1 || got[0].Host != "other.example.com" {
		t.Fatalf("after removing the host: %+v", got)
	}
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), "# the user denied this one in the app") {
		t.Fatalf("the entry's comment is gone:\n%s", data)
	}
	assertKept(t, path)
}
