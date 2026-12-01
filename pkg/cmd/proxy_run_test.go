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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyRunStartsTheCommandWithTheProxyEnv(t *testing.T) {
	home, _, link, address := runningProxy(t)
	want := proxyEnvJSON(t, home)
	out := filepath.Join(t.TempDir(), "env")

	// --no-ca-trust keeps the test away from the keychain.
	run := runCLIIn(t, home, home, []string{"DOPPLER_TOKEN=dp.ct.users-login"},
		"proxy", "run", "--no-ca-trust", "--", "sh", "-c", `env > "$0"; exit 7`, out)
	if run.code != 7 {
		t.Fatalf("proxy run exited %d, want the command's 7: %s", run.code, run.stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if name, value, ok := strings.Cut(line, "="); ok {
			got[name] = value
		}
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("the command's %s = %q, proxy env printed %q", name, got[name], value)
		}
	}
	if got["HTTPS_PROXY"] != "http://doppler:"+link.Token+"@"+address {
		t.Errorf("HTTPS_PROXY = %q", got["HTTPS_PROXY"])
	}
	if token := got["DOPPLER_TOKEN"]; !strings.HasPrefix(token, "dp.mask.") {
		t.Errorf("the command was given DOPPLER_TOKEN=%q, want the service token's placeholder and never the user's login", token)
	}
}

func TestProxyRunNeedsACommand(t *testing.T) {
	if run := runCLI(t, t.TempDir(), "proxy", "run"); run.code == 0 {
		t.Fatal("proxy run with no command succeeded")
	}
}

func TestExitCodeOfASignalledCommand(t *testing.T) {
	err := runCommandForExit(t, "kill -TERM $$")
	if got := exitCodeOf(err); got != 143 {
		t.Fatalf("exitCodeOf() = %d, want 143", got)
	}
}

func runCommandForExit(t *testing.T, script string) error {
	t.Helper()
	return exec.Command("sh", "-c", script).Run()
}
