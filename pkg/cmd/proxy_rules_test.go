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

package cmd

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DopplerHQ/cli/pkg/proxy"
)

func TestProxyRulesAddAndRemove(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	run := runCLI(t, home, "proxy", "rules", "add", "web/dev", "GITHUB_TOKEN", "--host", "api.github.com", "--path", "/repos/**", "--method", "get", "--json")
	if run.code != 0 {
		t.Fatalf("rules add exited %d: %s", run.code, run.stderr)
	}
	var view proxyPolicyView
	if err := json.Unmarshal([]byte(run.stdout), &view); err != nil {
		t.Fatal(err)
	}
	if rules := view.Bindings["GITHUB_TOKEN"]; len(rules) != 1 || rules[0].Host != "api.github.com" || rules[0].Methods[0] != "GET" || view.ID != "cfg-web-dev" {
		t.Fatalf("rules add printed %+v", view)
	}

	run = runCLI(t, home, "proxy", "rules", "remove", "web/dev", "GITHUB_TOKEN", "--host", "api.github.com", "--path", "/repos/**", "--method", "GET", "--json")
	view = proxyPolicyView{}
	if err := json.Unmarshal([]byte(run.stdout), &view); err != nil || run.code != 0 {
		t.Fatalf("rules remove printed %q: %v %s", run.stdout, err, run.stderr)
	}
	if len(view.Bindings) != 0 || view.Unbound != "deny" {
		t.Fatalf("after remove the policy is %+v", view)
	}
	if run := runCLI(t, home, "proxy", "rules", "remove", "web/dev", "GITHUB_TOKEN", "--host", "api.github.com"); run.code == 0 || !strings.Contains(run.stderr, "has no rule") {
		t.Fatalf("removing a missing rule exited %d: %s", run.code, run.stderr)
	}
}

// Two commands that change the same policy file at the same time both take effect.
func TestProxyRulesAddAtTheSameTime(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	secrets := []string{"A_TOKEN", "B_TOKEN", "C_TOKEN", "D_TOKEN", "E_TOKEN", "F_TOKEN"}
	var wg sync.WaitGroup
	codes := make([]int, len(secrets))
	for i, secret := range secrets {
		wg.Add(1)
		go func(i int, secret string) {
			defer wg.Done()
			codes[i] = runCLI(t, home, "proxy", "rules", "add", "web/dev", secret, "--host", "api.example.com").code
		}(i, secret)
	}
	wg.Wait()
	t.Setenv("HOME", home)
	cfg, _, err := proxy.LoadPolicyFile(proxy.ConfigPolicyPath("cfg-web-dev"))
	if err != nil {
		t.Fatal(err)
	}
	for i, secret := range secrets {
		if codes[i] != 0 || len(cfg.Bindings[secret]) != 1 {
			t.Errorf("%s: exit %d, rules %+v", secret, codes[i], cfg.Bindings[secret])
		}
	}
	data, _ := os.ReadFile(proxy.ConfigPolicyPath("cfg-web-dev"))
	if !strings.Contains(string(data), "# Destination policy") {
		t.Errorf("the policy file lost its comments:\n%s", data)
	}
}

func TestProxyRulesAllowOnceWritesAGrantForTheRunningProxy(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"VERCEL_TOKEN": "v"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"VERCEL_TOKEN": "p"})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	t.Setenv("HOME", home)
	state, err := proxy.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	link := state.GlobalLink
	if run := runCLI(t, home, "proxy", "rules", "allow-once", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--link", link); run.code == 0 || !strings.Contains(run.stderr, "Proxy not running") {
		t.Fatalf("allow-once with no proxy exited %d: %s", run.code, run.stderr)
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	info, _, _ := proxy.ReadLock()

	if run := runCLI(t, home, "proxy", "rules", "allow-once", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com"); run.code == 0 || !strings.Contains(run.stderr, `"link" not set`) {
		t.Fatalf("allow-once with no --link exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "rules", "allow-once", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--link", "lnk_99999999"); run.code == 0 || !strings.Contains(run.stderr, "there is no link lnk_99999999") {
		t.Fatalf("allow-once with an unknown link exited %d: %s", run.code, run.stderr)
	}
	// The global link uses web/dev, so a grant in web/prd for it would allow nothing.
	if run := runCLI(t, home, "proxy", "rules", "allow-once", "web/prd", "VERCEL_TOKEN", "--host", "api.vercel.com", "--link", link); run.code == 0 || !strings.Contains(run.stderr, "uses web/dev, not web/prd") {
		t.Fatalf("allow-once for a link of another config exited %d: %s", run.code, run.stderr)
	}
	run := runCLI(t, home, "proxy", "rules", "allow-once", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--method", "post", "--link", link, "--json")
	if run.code != 0 {
		t.Fatalf("allow-once exited %d: %s", run.code, run.stderr)
	}
	var grant proxyGrantView
	if err := json.Unmarshal([]byte(run.stdout), &grant); err != nil {
		t.Fatal(err)
	}
	expires, err := time.Parse(time.RFC3339, grant.Expires)
	if err != nil || grant.Run != info.Run || grant.Link != link || !strings.HasPrefix(grant.Grant, "g_") || grant.Methods[0] != "POST" ||
		time.Until(expires) < 30*time.Second || time.Until(expires) > 70*time.Second {
		t.Fatalf("allow-once printed %+v (%v)", grant, err)
	}
	cfg, _, err := proxy.LoadPolicyFile(proxy.ConfigPolicyPath("cfg-web-dev"))
	if err != nil {
		t.Fatal(err)
	}
	if rules := cfg.Bindings["VERCEL_TOKEN"]; len(rules) != 1 || !rules[0].Once || rules[0].Grant != grant.Grant || rules[0].Run != info.Run || rules[0].Link != link {
		t.Fatalf("VERCEL_TOKEN rules = %+v", rules)
	}
	// Allow Once clicked twice, one after the other or at the same time, prints the
	// grant that is there and writes no second one.
	again := runCLI(t, home, "proxy", "rules", "allow-once", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--method", "POST", "--link", link)
	if want := "Allowed VERCEL_TOKEN to api.vercel.com once (grant " + grant.Grant + ", unused until " + grant.Expires + ")"; again.code != 0 || strings.TrimSpace(again.stdout) != want {
		t.Fatalf("allow-once again exited %d, printed %q, want %q: %s", again.code, again.stdout, want, again.stderr)
	}
	var wg sync.WaitGroup
	twice := make([]proxyGrantView, 2)
	for i := range twice {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			run := runCLI(t, home, "proxy", "rules", "allow-once", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--method", "post", "--link", link, "--json")
			if err := json.Unmarshal([]byte(run.stdout), &twice[i]); run.code != 0 || err != nil {
				t.Errorf("allow-once at the same time exited %d (%v): %s", run.code, err, run.stderr)
			}
		}(i)
	}
	wg.Wait()
	for _, view := range twice {
		if view.Grant != grant.Grant || view.Expires != grant.Expires {
			t.Errorf("allow-once at the same time printed %+v, want grant %s until %s", view, grant.Grant, grant.Expires)
		}
	}
	cfg, _, _ = proxy.LoadPolicyFile(proxy.ConfigPolicyPath("cfg-web-dev"))
	if rules := cfg.Bindings["VERCEL_TOKEN"]; len(rules) != 1 {
		t.Fatalf("after four clicks, VERCEL_TOKEN rules = %+v", rules)
	}
	waitUntil(t, "the running proxy to reload the grant", func() bool {
		data, _ := os.ReadFile(proxy.EventsPath())
		return strings.Contains(string(data), `"type":"policy_reloaded"`)
	})

	if run := runCLI(t, home, "proxy", "rules", "remove", "web/dev", "VERCEL_TOKEN", "--grant", grant.Grant); run.code != 0 {
		t.Fatalf("rules remove --grant exited %d: %s", run.code, run.stderr)
	}
	cfg, _, _ = proxy.LoadPolicyFile(proxy.ConfigPolicyPath("cfg-web-dev"))
	if len(cfg.Bindings["VERCEL_TOKEN"]) != 0 {
		t.Fatalf("the grant is still there: %+v", cfg.Bindings)
	}
	if run := runCLI(t, home, "proxy", "rules", "remove", "web/dev", "VERCEL_TOKEN", "--json"); run.code == 0 || !strings.HasPrefix(strings.TrimSpace(run.stderr), `{"error":`) {
		t.Fatalf("rules remove with neither --host nor --grant exited %d: %s", run.code, run.stderr)
	}
}

// policyCLI runs a proxy command with --json and reads the policy it prints.
func policyCLI(t *testing.T, home string, args ...string) proxyPolicyView {
	t.Helper()
	run := runCLI(t, home, append([]string{"proxy"}, append(args, "--json")...)...)
	var view proxyPolicyView
	if err := json.Unmarshal([]byte(run.stdout), &view); err != nil || run.code != 0 {
		t.Fatalf("%s printed %q: %v %s", strings.Join(args, " "), run.stdout, err, run.stderr)
	}
	return view
}

func TestProxyRulesDenyAndRemoveDenied(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"VERCEL_TOKEN": "vc_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if view := policyCLI(t, home, "policy", "get", "web/dev"); view.Deny == nil || len(view.Deny) != 0 {
		t.Fatalf("policy get printed deny %#v, want {}", view.Deny)
	}

	policyCLI(t, home, "rules", "deny", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--method", "post", "--method", "DELETE")
	view := policyCLI(t, home, "rules", "deny", "web/dev", "VERCEL_TOKEN", "--host", "paste.example.com")
	if got := view.Deny["VERCEL_TOKEN"]; len(got) != 2 || got[0].Host != "api.vercel.com" || strings.Join(got[0].Methods, ",") != "POST,DELETE" ||
		got[1].Host != "paste.example.com" || got[1].Methods == nil || len(got[1].Methods) != 0 || len(view.Bindings) != 0 {
		t.Fatalf("after rules deny: deny %#v, bindings %#v", view.Deny, view.Bindings)
	}
	if run := runCLI(t, home, "proxy", "rules", "deny", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--path", "/x"); run.code == 0 {
		t.Fatal("rules deny took --path")
	}
	if run := runCLI(t, home, "proxy", "policy", "get", "web/dev"); !strings.Contains(run.stdout, "VERCEL_TOKEN denied at paste.example.com (every method)") {
		t.Fatalf("policy get printed %q", run.stdout)
	}

	// rules remove --denied takes an entry off and allows nothing.
	if run := runCLI(t, home, "proxy", "rules", "remove", "web/dev", "VERCEL_TOKEN", "--denied", "--host", "paste.example.com", "--method", "GET"); run.code != 1 || !strings.Contains(run.stderr, "denied every method") {
		t.Fatalf("taking one method off an entry for every method exited %d: %s", run.code, run.stderr)
	}
	view = policyCLI(t, home, "rules", "remove", "web/dev", "VERCEL_TOKEN", "--denied", "--host", "paste.example.com")
	if got := view.Deny["VERCEL_TOKEN"]; len(got) != 1 || got[0].Host != "api.vercel.com" || len(view.Bindings) != 0 {
		t.Fatalf("after rules remove --denied: deny %#v, bindings %#v", view.Deny, view.Bindings)
	}
	view = policyCLI(t, home, "rules", "remove", "web/dev", "VERCEL_TOKEN", "--denied", "--host", "api.vercel.com", "--method", "delete")
	if got := view.Deny["VERCEL_TOKEN"]; len(got) != 1 || strings.Join(got[0].Methods, ",") != "POST" {
		t.Fatalf("after taking DELETE off: %#v", view.Deny)
	}
	view = policyCLI(t, home, "rules", "remove", "web/dev", "VERCEL_TOKEN", "--denied", "--host", "api.vercel.com", "--method", "POST")
	if len(view.Deny) != 0 || len(view.Bindings) != 0 {
		t.Fatalf("after the last method came off: deny %#v, bindings %#v", view.Deny, view.Bindings)
	}
	if run := runCLI(t, home, "proxy", "rules", "remove", "web/dev", "VERCEL_TOKEN", "--denied", "--host", "api.vercel.com"); run.code != 1 || !strings.Contains(run.stderr, "is not denied at api.vercel.com") {
		t.Fatalf("removing an entry that is gone exited %d: %s", run.code, run.stderr)
	}
}

func TestProxyRulesAddTakesWhatItAllowsOffTheDenyList(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"VERCEL_TOKEN": "vc_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	policyCLI(t, home, "rules", "deny", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--method", "POST", "--method", "DELETE")
	policyCLI(t, home, "rules", "deny", "web/dev", "VERCEL_TOKEN", "--host", "paste.example.com")

	run := runCLI(t, home, "proxy", "rules", "add", "web/dev", "VERCEL_TOKEN", "--host", "api.vercel.com", "--method", "POST")
	if run.code != 0 || !strings.Contains(run.stdout, "No longer denied: VERCEL_TOKEN at api.vercel.com POST") {
		t.Fatalf("rules add exited %d and printed %q %s", run.code, run.stdout, run.stderr)
	}
	if got := policyCLI(t, home, "policy", "get", "web/dev").Deny["VERCEL_TOKEN"]; len(got) != 2 || strings.Join(got[0].Methods, ",") != "DELETE" {
		t.Fatalf("after rules add: %#v", got)
	}

	// An Allow Once grant ends, so it leaves the deny list alone.
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	link := readState(t, home).Links[0]
	if run := runCLI(t, home, "proxy", "rules", "allow-once", "web/dev", "VERCEL_TOKEN", "--host", "paste.example.com", "--link", link.ID); run.code != 0 {
		t.Fatalf("rules allow-once exited %d: %s", run.code, run.stderr)
	}
	if got := policyCLI(t, home, "policy", "get", "web/dev").Deny["VERCEL_TOKEN"]; len(got) != 2 {
		t.Fatalf("after rules allow-once: %#v", got)
	}

	// With --json, rules add names what it took off, and other commands do not.
	view := policyCLI(t, home, "rules", "add", "web/dev", "VERCEL_TOKEN", "--host", "*.vercel.com")
	if got := view.Undenied["VERCEL_TOKEN"]; len(view.Undenied) != 1 || len(got) != 1 || got[0].Host != "api.vercel.com" {
		t.Fatalf("rules add --json printed undenied %#v", view.Undenied)
	}
	if got := view.Deny["VERCEL_TOKEN"]; len(got) != 1 || got[0].Host != "paste.example.com" {
		t.Fatalf("after the wildcard rule: %#v", view.Deny)
	}
	if run := runCLI(t, home, "proxy", "policy", "get", "web/dev", "--json"); strings.Contains(run.stdout, "undenied") {
		t.Fatalf("policy get printed undenied: %s", run.stdout)
	}
}
