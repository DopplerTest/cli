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

	"github.com/DopplerHQ/cli/pkg/proxy"
)

func TestProxySettingsSetAndGet(t *testing.T) {
	home := t.TempDir()
	run := runCLI(t, home, "proxy", "settings", "set", "passthrough", "api.anthropic.com,claude.ai", "--json")
	if run.code != 0 {
		t.Fatalf("settings set exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "settings", "set", "default_unbound", "trust-first-use"); run.code != 0 {
		t.Fatalf("settings set exited %d: %s", run.code, run.stderr)
	}
	run = runCLI(t, home, "proxy", "settings", "get", "--json")
	var view proxySettingsView
	if err := json.Unmarshal([]byte(run.stdout), &view); err != nil || run.code != 0 {
		t.Fatalf("settings get printed %q: %v %s", run.stdout, err, run.stderr)
	}
	if strings.Join(view.Passthrough, ",") != "api.anthropic.com,claude.ai" || view.DefaultUnbound != "trust-first-use" ||
		view.ListenAddress != proxy.DefaultListenAddress || view.ProtocolUpgrades != "refuse" {
		t.Fatalf("settings = %+v", view)
	}
	if run := runCLI(t, home, "proxy", "settings", "set", "global_link", "x"); run.code == 0 {
		t.Fatal("settings set of a key it does not own succeeded")
	}
}
