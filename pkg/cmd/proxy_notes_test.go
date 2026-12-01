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
	"strings"
	"testing"

	"github.com/DopplerHQ/cli/pkg/proxy"
)

func TestProxyNotesNameTheServedConfigsBindings(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	t.Setenv("HOME", home)
	if err := proxy.WriteFileAtomic(proxy.ConfigPolicyPath("cfg-web-dev"), []byte("bindings:\n  GITHUB_TOKEN:\n    - host: api.github.com\n")); err != nil {
		t.Fatal(err)
	}
	run := runCLI(t, home, "proxy", "notes")
	if run.code != 0 || !strings.Contains(run.stdout, "dp.mask.") || !strings.Contains(run.stdout, "- GITHUB_TOKEN: api.github.com") {
		t.Fatalf("notes exited %d: %s", run.code, run.stdout)
	}
	if strings.Contains(run.stdout, "ghp_real") || strings.Contains(run.stdout, readState(t, home).Links[0].Token) {
		t.Fatal("notes printed a secret or the link token")
	}
}

func TestProxyNotesWithNoConfigAdded(t *testing.T) {
	run := runCLI(t, t.TempDir(), "proxy", "notes")
	if run.code != 0 || !strings.Contains(run.stdout, "No secret has an allowed destination yet") {
		t.Fatalf("notes exited %d: %s", run.code, run.stdout)
	}
}
