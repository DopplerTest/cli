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
