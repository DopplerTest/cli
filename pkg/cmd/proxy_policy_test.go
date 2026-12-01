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
	"strings"
	"testing"
)

func TestProxyPolicySetAndGet(t *testing.T) {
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

	if run := runCLI(t, home, "proxy", "policy", "set", "web/dev", "unbound", "trust-first-use"); run.code != 0 {
		t.Fatalf("policy set exited %d: %s", run.code, run.stderr)
	}
	run = runCLI(t, home, "proxy", "rules", "remove", "web/dev", "GITHUB_TOKEN", "--host", "api.github.com", "--path", "/repos/**", "--method", "GET", "--json")
	view = proxyPolicyView{}
	if err := json.Unmarshal([]byte(run.stdout), &view); err != nil || run.code != 0 {
		t.Fatalf("rules remove printed %q: %v %s", run.stdout, err, run.stderr)
	}
	if len(view.Bindings) != 0 || view.Unbound != "trust-first-use" {
		t.Fatalf("after remove the policy is %+v", view)
	}
	if run := runCLI(t, home, "proxy", "rules", "remove", "web/dev", "GITHUB_TOKEN", "--host", "api.github.com"); run.code == 0 || !strings.Contains(run.stderr, "has no rule") {
		t.Fatalf("removing a missing rule exited %d: %s", run.code, run.stderr)
	}
}

func TestProxyPolicyGetPrintsTheMethods(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "policy", "set", "web/dev", "method.AWS_SECRET_ACCESS_KEY", `{"kind":"aws_sigv4","region":"us-east-1","access_key_id":"AWS_ACCESS_KEY_ID"}`); run.code != 0 {
		t.Fatalf("policy set exited %d: %s", run.code, run.stderr)
	}
	run := runCLI(t, home, "proxy", "policy", "get", "web/dev", "--json")
	var view map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &view); err != nil || run.code != 0 {
		t.Fatalf("policy get printed %q: %v %s", run.stdout, err, run.stderr)
	}
	method, _ := view["methods"].(map[string]any)["AWS_SECRET_ACCESS_KEY"].(map[string]any)
	if method["kind"] != "aws_sigv4" || method["access_key_id"] != "AWS_ACCESS_KEY_ID" {
		t.Fatalf("policy get methods = %v", view["methods"])
	}
}
