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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DopplerHQ/cli/pkg/proxy"
)

// linkedDir makes a directory and returns it with symlinks resolved, the way a link
// stores it.
func linkedDir(t *testing.T, parts ...string) string {
	t.Helper()
	dir := filepath.Join(append([]string{t.TempDir()}, parts...)...)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return resolved
}

func linkJSON(t *testing.T, home string, args ...string) proxyLinkDetailView {
	t.Helper()
	run := runCLI(t, home, append(args, "--json")...)
	if run.code != 0 {
		t.Fatalf("%v exited %d: %s", args, run.code, run.stderr)
	}
	var view proxyLinkDetailView
	if err := json.Unmarshal([]byte(run.stdout), &view); err != nil {
		t.Fatalf("%v printed %q: %v", args, run.stdout, err)
	}
	return view
}

func waitForEnvFile(t *testing.T, linkID, holds string) string {
	t.Helper()
	var env []byte
	waitUntil(t, "the env file of "+linkID, func() bool {
		env, _ = os.ReadFile(proxy.LinkEnvPath(linkID))
		return strings.Contains(string(env), holds)
	})
	return string(env)
}

// A running proxy serves a new directory link next to the global link, and linking
// the directory again replaces its link with a new ID and token.
func TestProxyLinkGivesADirectoryItsOwnLink(t *testing.T) {
	home, apiURL, global, address := runningProxy(t)
	if run := addConfig(t, home, apiURL, "web", "prd"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	dir := linkedDir(t, "site")

	first := linkJSON(t, home, "proxy", "link", "web/prd", "--dir", dir)
	if first.Dir != dir || first.Config != "cfg-web-prd" || first.Label != "web/prd" || first.Global || first.ID == global.ID {
		t.Fatalf("link printed %+v", first)
	}
	state := readState(t, home)
	firstLink, ok := state.FindLink(first.ID)
	if !ok || len(state.Links) != 2 {
		t.Fatalf("links = %+v", state.Links)
	}
	env := waitForEnvFile(t, first.ID, "GITHUB_TOKEN=")
	if strings.Contains(env, "ghp_prd") || strings.Contains(env, "ghp_dev") {
		t.Fatalf("env file = %s", env)
	}
	for _, token := range []string{global.Token, firstLink.Token} {
		if got := connectStatus(t, address, token); got != http.StatusOK {
			t.Fatalf("CONNECT with a link token got %d", got)
		}
	}

	second := linkJSON(t, home, "proxy", "link", "web/dev", "--dir", dir)
	state = readState(t, home)
	secondLink, _ := state.FindLink(second.ID)
	if second.ID == first.ID || secondLink.Token == firstLink.Token || second.Config != "cfg-web-dev" || len(state.Links) != 2 {
		t.Fatalf("linking again printed %+v, links = %+v", second, state.Links)
	}
	if _, ok := state.FindLink(first.ID); ok {
		t.Fatal("the replaced link is still in proxy.yaml")
	}
	waitForEnvFile(t, second.ID, "GITHUB_TOKEN=")
	waitUntil(t, "the replaced link's token to be refused", func() bool {
		return connectStatus(t, address, firstLink.Token) == http.StatusProxyAuthRequired
	})
	if _, err := os.Stat(proxy.LinkDir(first.ID)); !os.IsNotExist(err) {
		t.Fatalf("the replaced link's folder is still there: %v", err)
	}
}

func TestProxyLinkNeedsAnAddedConfigAndAnExistingDirectory(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	dir := linkedDir(t, "site")
	if run := runCLI(t, home, "proxy", "link", "web/prd", "--dir", dir); run.code == 0 || !strings.Contains(run.stderr, "web/prd has not been added") {
		t.Fatalf("link to a config not added exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "link", "web/dev", "--dir", filepath.Join(dir, "missing")); run.code == 0 {
		t.Fatalf("link to a missing directory exited 0: %s", run.stdout)
	}
	if run := runCLI(t, home, "proxy", "link", "web/dev", "--dir", dir, "--no-dir"); run.code == 0 || !strings.Contains(run.stderr, "not both") {
		t.Fatalf("link with --dir and --no-dir exited %d: %s", run.code, run.stderr)
	}
	if links := readState(t, home).Links; len(links) != 1 {
		t.Fatalf("links = %+v, want only the global link", links)
	}
}

func TestProxyUnlinkRemovesALinkButNotTheGlobalOne(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	global := readState(t, home).GlobalLink
	dir := linkedDir(t, "site")
	inside := filepath.Join(dir, "app")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	linked := linkJSON(t, home, "proxy", "link", "web/dev", "--dir", dir)

	if run := runCLI(t, home, "proxy", "unlink", "--link", global); run.code == 0 || !strings.Contains(run.stderr, "global link cannot be removed") {
		t.Fatalf("unlink of the global link exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "unlink", "--dir", inside); run.code == 0 || !strings.Contains(run.stderr, "uses the link of "+dir) {
		t.Fatalf("unlink inside a linked directory exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "unlink", "--dir", t.TempDir()); run.code == 0 || !strings.Contains(run.stderr, "has no link") {
		t.Fatalf("unlink of a directory with no link exited %d: %s", run.code, run.stderr)
	}
	if links := readState(t, home).Links; len(links) != 2 {
		t.Fatalf("a refused unlink changed the links: %+v", links)
	}

	removed := linkJSON(t, home, "proxy", "unlink", "--dir", dir)
	if removed.ID != linked.ID || removed.Dir != dir {
		t.Fatalf("unlink printed %+v", removed)
	}
	state := readState(t, home)
	if len(state.Links) != 1 || state.Links[0].ID != global {
		t.Fatalf("links = %+v, want only the global link", state.Links)
	}
	if _, err := os.Stat(proxy.LinkDir(linked.ID)); !os.IsNotExist(err) {
		t.Fatalf("the removed link's folder is still there: %v", err)
	}
}

func TestProxyLinksListsEveryLink(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	api.add("web", "prd", "cfg-web-prd", map[string]string{})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	dir := linkedDir(t, "site")
	linkJSON(t, home, "proxy", "link", "web/prd", "--dir", dir)
	run := runCLI(t, home, "proxy", "link", "web/prd", "--no-dir")
	noDir := strings.TrimSpace(run.stdout)
	if run.code != 0 || !strings.HasPrefix(noDir, "lnk_") || strings.Contains(noDir, "\n") {
		t.Fatalf("link --no-dir exited %d and printed %q: %s", run.code, run.stdout, run.stderr)
	}

	run = runCLI(t, home, "proxy", "links", "--json")
	var views []proxyLinkDetailView
	if err := json.Unmarshal([]byte(run.stdout), &views); err != nil || run.code != 0 {
		t.Fatalf("links printed %q: %v %s", run.stdout, err, run.stderr)
	}
	if len(views) != 3 || !views[0].Global || views[0].Label != "web/dev" ||
		views[1].Dir != dir || views[1].Config != "cfg-web-prd" || views[1].Global ||
		views[2].ID != noDir || views[2].Dir != "" || views[2].Global || views[2].CreatedAt == "" {
		t.Fatalf("links printed %+v", views)
	}
	if run := runCLI(t, home, "proxy", "links"); run.code != 0 || !strings.Contains(run.stdout, views[1].ID) || !strings.Contains(run.stdout, "(global)") {
		t.Fatalf("links printed %q: %s", run.stdout, run.stderr)
	}
}

// A link to a folder that was deleted under a symlinked parent can still be removed
// by the path it was linked with.
func TestProxyUnlinkFindsADeletedFolderUnderASymlink(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.MkdirAll(filepath.Join(real, "site"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(base, "alias")); err != nil {
		t.Fatal(err)
	}
	site := filepath.Join(base, "alias", "site")
	linked := linkJSON(t, home, "proxy", "link", "web/dev", "--dir", site)
	if err := os.Remove(filepath.Join(real, "site")); err != nil {
		t.Fatal(err)
	}
	if removed := linkJSON(t, home, "proxy", "unlink", "--dir", site); removed.ID != linked.ID {
		t.Fatalf("unlink removed %+v, want %s", removed, linked.ID)
	}
}
