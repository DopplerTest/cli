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
	"path/filepath"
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

// The notes follow protocol_upgrades in proxy.yaml, so an agent is told an upgraded
// connection is refused only while it is.
func TestProxyNotesFollowTheUpgradesSetting(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "notes"); run.code != 0 || !strings.Contains(run.stdout, "upgraded connection is refused") {
		t.Fatalf("notes exited %d: %s", run.code, run.stdout)
	}
	t.Setenv("HOME", home)
	state := readState(t, home)
	state.ProtocolUpgrades = "tunnel"
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	run := runCLI(t, home, "proxy", "notes")
	if run.code != 0 || !strings.Contains(run.stdout, "upgraded connection is allowed") || strings.Contains(run.stdout, "upgraded connection is refused") {
		t.Fatalf("with protocol_upgrades tunnel, notes exited %d: %s", run.code, run.stdout)
	}
}

func TestProxyNotesWithNoConfigAdded(t *testing.T) {
	run := runCLI(t, t.TempDir(), "proxy", "notes")
	if run.code != 0 || !strings.Contains(run.stdout, "No secret has an allowed destination yet") {
		t.Fatalf("notes exited %d: %s", run.code, run.stdout)
	}
}

// Notes describe the config of the link proxy env and proxy run would use: the
// directory's link, or the one --link or --global names.
func TestProxyNotesDescribeTheLinksConfig(t *testing.T) {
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
	for id, host := range map[string]string{"cfg-web-dev": "dev.example.com", "cfg-web-prd": "prd.example.com"} {
		if err := proxy.WriteFileAtomic(proxy.ConfigPolicyPath(id), []byte("bindings:\n  GITHUB_TOKEN:\n    - host: "+host+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	dir := linkedDir(t, "site")
	inside := filepath.Join(dir, "app")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	linked := linkJSON(t, home, "proxy", "link", "web/prd", "--dir", dir)

	for _, c := range []struct {
		name, dir string
		args      []string
		host      string
	}{
		{"the directory's link", inside, nil, "prd.example.com"},
		{"the global link with no directory link", home, nil, "dev.example.com"},
		{"--global", inside, []string{"--global"}, "dev.example.com"},
		{"--link", home, []string{"--link", linked.ID}, "prd.example.com"},
		{"--dir", home, []string{"--dir", inside}, "prd.example.com"},
	} {
		run := runCLIIn(t, home, c.dir, nil, append([]string{"proxy", "notes"}, c.args...)...)
		other := "dev.example.com"
		if c.host == other {
			other = "prd.example.com"
		}
		if run.code != 0 || !strings.Contains(run.stdout, "- GITHUB_TOKEN: "+c.host) || strings.Contains(run.stdout, other) {
			t.Fatalf("notes for %s exited %d: %s %s", c.name, run.code, run.stdout, run.stderr)
		}
	}
	if run := runCLI(t, home, "proxy", "notes", "--link", "lnk_missing"); run.code == 0 || !strings.Contains(run.stderr, "there is no link") {
		t.Fatalf("notes for an unknown link exited %d: %s", run.code, run.stderr)
	}
}

// Notes in a set-up directory with no link link it, as proxy env does, so the notes
// describe the config the agent's process then gets.
func TestProxyNotesLinkASetUpDirectory(t *testing.T) {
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
	if err := proxy.WriteFileAtomic(proxy.ConfigPolicyPath("cfg-web-prd"), []byte("bindings:\n  GITHUB_TOKEN:\n    - host: prd.example.com\n")); err != nil {
		t.Fatal(err)
	}
	dir := linkedDir(t, "site")
	if run := runCLI(t, home, "configure", "set", "project=web", "config=prd", "--scope", dir); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	run := runCLIIn(t, home, dir, nil, "proxy", "notes")
	if run.code != 0 || !strings.Contains(run.stdout, "- GITHUB_TOKEN: prd.example.com") || !strings.Contains(run.stderr, "Linked "+dir+" to web/prd") {
		t.Fatalf("notes exited %d: %s %s", run.code, run.stdout, run.stderr)
	}
	if link, ok := readState(t, home).LinkAt(dir); !ok || link.Config != "cfg-web-prd" {
		t.Fatalf("links = %+v, want one for %s", readState(t, home).Links, dir)
	}
}

// Notes list the linked folders under the current directory, or inside a run under the
// folder it started in, each with its config and hosts. A folder outside is not listed.
func TestProxyNotesListTheLinkedFoldersUnderTheStart(t *testing.T) {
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
	if err := proxy.WriteFileAtomic(proxy.ConfigPolicyPath("cfg-web-prd"), []byte("bindings:\n  GITHUB_TOKEN:\n    - host: prd.example.com\n")); err != nil {
		t.Fatal(err)
	}
	start := linkedDir(t, "server")
	nested := filepath.Join(start, "tokens-server")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := linkedDir(t, "elsewhere")
	startLink := linkJSON(t, home, "proxy", "link", "web/dev", "--dir", start)
	linkJSON(t, home, "proxy", "link", "web/prd", "--dir", nested)
	linkJSON(t, home, "proxy", "link", "web/prd", "--dir", outside)
	inRun := []string{proxyRunMarkEnv + "=" + startLink.ID, proxyRunStartDirEnv + "=" + start, proxyRunStartLinkEnv + "=" + startLink.ID}

	for _, c := range []struct {
		name string
		env  []string
	}{
		{"outside a run", nil},
		{"inside a run", inRun},
	} {
		run := runCLIIn(t, home, start, c.env, "proxy", "notes")
		n := strings.Join(strings.Fields(run.stdout), " ")
		if run.code != 0 || !strings.Contains(n, "- "+nested+" (web/prd) - GITHUB_TOKEN: prd.example.com") || !strings.Contains(n, " proxy run -- <command>`") || strings.Contains(n, outside) || strings.Contains(n, "- "+start+" ") {
			t.Errorf("notes %s exited %d: %s %s", c.name, run.code, run.stdout, run.stderr)
		}
	}
	if run := runCLIIn(t, home, outside, nil, "proxy", "notes"); run.code != 0 || strings.Contains(run.stdout, "Folders with their own secrets") {
		t.Errorf("notes in a folder with no linked folder under it exited %d: %s", run.code, run.stdout)
	}
}
