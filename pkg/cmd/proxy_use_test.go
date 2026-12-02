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
	"testing"
	"time"

	"github.com/DopplerHQ/cli/pkg/proxy"
)

func TestProxyUseMovesTheGlobalLinkAndKeepsItsIDAndToken(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd", "PRD_ONLY": "x"})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	before := readState(t, home).Links[0]

	run := runCLI(t, home, "proxy", "use", "web/prd", "--json")
	if run.code != 0 {
		t.Fatalf("use exited %d: %s", run.code, run.stderr)
	}
	var printed proxyConfigView
	if err := json.Unmarshal([]byte(run.stdout), &printed); err != nil {
		t.Fatal(err)
	}
	if printed.ID != "cfg-web-prd" || len(printed.Links) != 1 || printed.Links[0].ID != before.ID || !printed.Links[0].Global {
		t.Fatalf("use printed %+v", printed)
	}
	if strings.Contains(run.stdout, before.Token) {
		t.Fatal("use printed the link token")
	}
	state := readState(t, home)
	after, _ := state.FindLink(state.GlobalLink)
	if after.ID != before.ID || after.Token != before.Token || after.Config != "cfg-web-prd" {
		t.Fatalf("global link before %+v, after %+v", before, after)
	}

	if run := runCLI(t, home, "proxy", "use", "web/stg"); run.code == 0 || !strings.Contains(run.stderr, "has not been added") {
		t.Fatalf("use of a config not added exited %d: %s", run.code, run.stderr)
	}
}

func TestProxyUseReachesARunningProxyWithoutARestart(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd", "PRD_ONLY": "x"})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	link := readState(t, home).Links[0]
	envPath := proxy.LinkEnvPath(link.ID)
	var devEnv []byte
	waitUntil(t, "the dev env file", func() bool {
		devEnv, _ = os.ReadFile(envPath)
		return strings.Contains(string(devEnv), "GITHUB_TOKEN=")
	})

	if run := runCLI(t, home, "proxy", "use", "web/prd"); run.code != 0 {
		t.Fatalf("use exited %d: %s", run.code, run.stderr)
	}
	var prdEnv []byte
	waitUntil(t, "the prd env file", func() bool {
		prdEnv, _ = os.ReadFile(envPath)
		return strings.Contains(string(prdEnv), "PRD_ONLY=")
	})
	if placeholderOf(t, devEnv, "GITHUB_TOKEN") != placeholderOf(t, prdEnv, "GITHUB_TOKEN") {
		t.Fatalf("GITHUB_TOKEN's placeholder changed:\n%s\n%s", devEnv, prdEnv)
	}
}

// proxy env run right after proxy use prints the placeholders of the config the link
// moved to, even while the proxy is still loading it.
func TestProxyEnvWaitsForTheConfigProxyUseMovedTo(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd", "PRD_ONLY": "x"})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	envPath := proxy.LinkEnvPath(readState(t, home).Links[0].ID)
	waitUntil(t, "the dev env file", func() bool {
		devEnv, _ := os.ReadFile(envPath)
		return strings.Contains(string(devEnv), "GITHUB_TOKEN=")
	})
	// Each read of secrets now takes a second, so the proxy loads prd after proxy use
	// returns.
	api.mu.Lock()
	api.audit = func(path, _ string) {
		if path == "/v3/configs/config/secrets" {
			time.Sleep(time.Second)
		}
	}
	api.mu.Unlock()

	if run := runCLI(t, home, "proxy", "use", "web/prd"); run.code != 0 {
		t.Fatalf("use exited %d: %s", run.code, run.stderr)
	}
	run := runCLI(t, home, "proxy", "env", "--format", "env")
	if run.code != 0 || !strings.Contains(run.stdout, "PRD_ONLY=") {
		t.Fatalf("env exited %d, want prd's placeholders:\n%s%s", run.code, run.stdout, run.stderr)
	}
}

// proxy env stops at once, with a message, for a config the proxy does not serve.
func TestProxyEnvRefusesAConfigTheProxyDoesNotServe(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd"})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	envPath := proxy.LinkEnvPath(readState(t, home).Links[0].ID)
	waitUntil(t, "the dev env file", func() bool {
		devEnv, _ := os.ReadFile(envPath)
		return strings.Contains(string(devEnv), "GITHUB_TOKEN=")
	})
	t.Setenv("HOME", home)
	if err := proxy.WriteFileAtomic(proxy.ConfigPolicyPath("cfg-web-prd"), []byte("bindngs: {}\n")); err != nil {
		t.Fatal(err)
	}
	if run := runCLI(t, home, "proxy", "use", "web/prd"); run.code != 0 {
		t.Fatalf("use exited %d: %s", run.code, run.stderr)
	}
	began := time.Now()
	run := runCLI(t, home, "proxy", "env", "--format", "env")
	if run.code == 0 || !strings.Contains(run.stderr, "The proxy is not serving web/prd") {
		t.Fatalf("env exited %d: %s%s", run.code, run.stdout, run.stderr)
	}
	if waited := time.Since(began); waited >= newLinkWait {
		t.Fatalf("env waited %s for a config the proxy reported not served", waited)
	}
}

func placeholderOf(t *testing.T, env []byte, name string) string {
	t.Helper()
	for _, entry := range proxy.ParseAgentEnv(string(env)) {
		if value, ok := strings.CutPrefix(entry, name+"="); ok {
			return value
		}
	}
	t.Fatalf("%s is not in %s", name, env)
	return ""
}

func TestProxyUseWarnsOfAConfigThatDoesNotLoad(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	api.add("web", "prd", "cfg-web-prd", map[string]string{})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	t.Setenv("HOME", home)
	if err := proxy.WriteFileAtomic(proxy.ConfigPolicyPath("cfg-web-prd"), []byte("bindngs: {}\n")); err != nil {
		t.Fatal(err)
	}
	run := runCLI(t, home, "proxy", "use", "web/prd")
	if run.code != 0 || !strings.Contains(run.stderr, "serves this link with no config") {
		t.Fatalf("use exited %d: %s", run.code, run.stderr)
	}

	// A config another link uses is already served, so the proxy keeps its last rules.
	state, err := proxy.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	other, err := state.NewLink("cfg-web-dev", "", "now")
	if err != nil {
		t.Fatal(err)
	}
	state.Links = append(state.Links, other)
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	if err := proxy.WriteFileAtomic(proxy.ConfigPolicyPath("cfg-web-dev"), []byte("bindngs: {}\n")); err != nil {
		t.Fatal(err)
	}
	run = runCLI(t, home, "proxy", "use", "web/dev")
	if run.code != 0 || !strings.Contains(run.stderr, "with the rules it last loaded for web/dev") {
		t.Fatalf("use of a config another link uses exited %d: %s", run.code, run.stderr)
	}
}
