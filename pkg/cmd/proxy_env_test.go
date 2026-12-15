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
	"github.com/DopplerHQ/cli/pkg/proxy"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// runningProxy adds web/dev to a proxy in a new home folder, starts it, and waits for

// the global link's env file.

func runningProxy(t *testing.T) (home, apiURL string, link proxy.LinkEntry, address string) {
	t.Helper()
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd"})
	home = t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	address = freeAddress(t)
	startProxy(t, home, address, "--api-host", server.URL)
	link = readState(t, home).Links[0]
	waitUntil(t, "the link's env file", func() bool {
		env, _ := os.ReadFile(proxy.LinkEnvPath(link.ID))
		return strings.Contains(string(env), "GITHUB_TOKEN=")
	})
	return home, server.URL, link, address
}

func proxyEnvJSON(t *testing.T, home string, args ...string) map[string]string {
	t.Helper()
	run := runCLI(t, home, append([]string{"proxy", "env", "--format", "json"}, args...)...)
	if run.code != 0 {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
	var env map[string]string
	if err := json.Unmarshal([]byte(run.stdout), &env); err != nil {
		t.Fatalf("proxy env printed %q: %v", run.stdout, err)
	}
	return env
}

func TestProxyEnvPrintsTheLinksAddressAndPlaceholders(t *testing.T) {
	home, _, link, address := runningProxy(t)
	env := proxyEnvJSON(t, home)

	wantProxy := "http://doppler:" + link.Token + "@" + address
	for _, name := range []string{"HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"} {
		if env[name] != wantProxy {
			t.Errorf("%s = %q, want the proxy address with the link token", name, env[name])
		}
	}
	if !strings.HasPrefix(env["GITHUB_TOKEN"], "dp.mask.") {
		t.Errorf("GITHUB_TOKEN = %q, want a placeholder", env["GITHUB_TOKEN"])
	}
	for _, name := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "CODEX_CA_CERTIFICATE"} {
		path := env[name]
		if filepath.Dir(path) != proxy.LinkDir(link.ID) {
			t.Errorf("%s = %q, want a file in the link's folder", name, path)
			continue
		}
		if data, err := os.ReadFile(path); err != nil || !strings.Contains(string(data), "BEGIN CERTIFICATE") {
			t.Errorf("%s names %s: %v", name, path, err)
		}
	}
	if env["NODE_EXTRA_CA_CERTS"] != filepath.Join(proxyRoot(home), "ca.crt") {
		t.Errorf("NODE_EXTRA_CA_CERTS = %q, want the proxy's CA", env["NODE_EXTRA_CA_CERTS"])
	}
	for name, value := range env {
		if strings.Contains(value, "ghp_dev") {
			t.Errorf("%s carries the real value", name)
		}
	}

	envFormat := runCLI(t, home, "proxy", "env")
	if envFormat.code != 0 || !strings.Contains(envFormat.stdout, "\nexport GITHUB_TOKEN="+env["GITHUB_TOKEN"]+"\n") {
		t.Errorf("env format exited %d: %s", envFormat.code, envFormat.stdout)
	}
	docker := runCLI(t, home, "proxy", "env", "--format", "docker")
	if docker.code != 0 || !strings.Contains(docker.stdout, "\nGITHUB_TOKEN="+env["GITHUB_TOKEN"]+"\n") {
		t.Errorf("docker format exited %d: %s", docker.code, docker.stdout)
	}
}

func TestProxyEnvProxyHostAndCAPathChangeOnlyThoseParts(t *testing.T) {
	home, _, link, address := runningProxy(t)
	plain := proxyEnvJSON(t, home)
	moved := proxyEnvJSON(t, home, "--proxy-host", "host.docker.internal", "--ca-path", "/run/doppler/ca.pem")

	_, port, _ := net.SplitHostPort(address)
	u, err := url.Parse(moved["HTTPS_PROXY"])
	if err != nil {
		t.Fatal(err)
	}
	if password, _ := u.User.Password(); u.Hostname() != "host.docker.internal" || u.Port() != port || password != link.Token {
		t.Errorf("HTTPS_PROXY with --proxy-host = %q", moved["HTTPS_PROXY"])
	}
	caVars := []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "CODEX_CA_CERTIFICATE", "NODE_EXTRA_CA_CERTS"}
	for _, name := range caVars {
		if moved[name] != "/run/doppler/ca.pem" {
			t.Errorf("%s with --ca-path = %q", name, moved[name])
		}
	}
	for name, value := range plain {
		if strings.HasSuffix(strings.ToUpper(name), "_PROXY") && name != "NO_PROXY" && name != "no_proxy" || contains(caVars, name) {
			continue
		}
		if moved[name] != value {
			t.Errorf("%s changed from %q to %q", name, value, moved[name])
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func TestProxyEnvWithNoConfigAdded(t *testing.T) {
	home := t.TempDir()
	run := runCLI(t, home, "proxy", "env")
	if run.code != 1 || !strings.Contains(run.stderr, "No config has been added. Run: ") || !strings.Contains(run.stderr, "proxy configs add -p <project> -c <config>") {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
}

func TestProxyEnvNeedsTheRunLockNotAnOpenPort(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	state := readState(t, home)
	state.ListenAddress = listener.Addr().String()
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	run := runCLI(t, home, "proxy", "env")
	if run.code != 1 || !strings.Contains(run.stderr, "Proxy not running. Start it first: ") {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
}

func TestProxyEnvAddsTheDirectorysSetupConfig(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	// The working directory a child sees has its links resolved, so the scopes are too.
	resolvedHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	devDir := filepath.Join(resolvedHome, "web-dev")
	prdDir := filepath.Join(resolvedHome, "web-prd")
	for dir, config := range map[string]string{devDir: "dev", prdDir: "prd"} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if run := runCLI(t, home, "configure", "set", "project=web", "config="+config, "--scope", dir); run.code != 0 {
			t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
		}
	}

	// The login is passed as a flag: configure set token would write it to the
	// system keychain.
	run := runCLIIn(t, home, prdDir, nil, "proxy", "env", "--token", "dp.ct.login", "--api-host", server.URL)
	if run.code != 1 || !strings.Contains(run.stderr, "Added web/prd to the proxy") ||
		!strings.Contains(run.stderr, "Linked "+prdDir+" to web/prd, for its doppler setup") ||
		!strings.Contains(run.stderr, "Proxy not running") {
		t.Fatalf("proxy env in a web/prd directory exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	if _, ok := state.FindConfig("cfg-web-prd"); !ok {
		t.Fatal("web/prd was not added")
	}
	prdLink, ok := state.LinkAt(prdDir)
	if !ok || prdLink.Config != "cfg-web-prd" {
		t.Fatalf("links = %+v, want one for %s on cfg-web-prd", state.Links, prdDir)
	}
	if strings.Contains(run.stderr, "unlink") {
		t.Errorf("the link message offers an unlink, which the next run would undo: %q", run.stderr)
	}
	if strings.Count(run.stderr, "\n") > 4 {
		t.Errorf("more than the three expected lines on stderr: %q", run.stderr)
	}

	// A directory set up for the global link's config gets a link of its own too, so
	// its processes hold placeholders no other directory's can use.
	run = runCLI(t, home, "proxy", "env", "--dir", devDir, "--token", "dp.ct.login", "--api-host", server.URL)
	if run.code != 1 || !strings.Contains(run.stderr, "Linked "+devDir+" to web/dev") || !strings.Contains(run.stderr, "Proxy not running") {
		t.Fatalf("proxy env for a web/dev directory exited %d: %s", run.code, run.stderr)
	}
	state = readState(t, home)
	if devLink, ok := state.LinkAt(devDir); !ok || devLink.Config != "cfg-web-dev" || devLink.ID == state.GlobalLink {
		t.Fatalf("links = %+v, want one for %s on cfg-web-dev", state.Links, devDir)
	}

	// A folder inside a set-up directory uses the directory's link, and --global the
	// global link. Neither makes a link.
	inside := filepath.Join(prdDir, "app")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"proxy", "env"}, {"proxy", "env", "--global"}} {
		run = runCLIIn(t, home, inside, nil, args...)
		if run.code != 1 || !strings.Contains(run.stderr, "Proxy not running") || strings.Contains(run.stderr, "Linked") {
			t.Fatalf("%v exited %d: %s", args, run.code, run.stderr)
		}
	}
	if links := readState(t, home).Links; len(links) != 3 {
		t.Fatalf("links = %+v, want the global link and the two directories'", links)
	}
}

// A project and config from the environment can change from one command to the next,
// so they make no link: the global link is used when it has that config, and
// otherwise proxy env says how to link the directory. A config not added is not
// added for them, so no service token is made for a command that refuses.
func TestProxyEnvMakesNoLinkForAnEnvironmentSetup(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	api.add("web", "prd", "cfg-web-prd", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	dir := linkedDir(t, "site")
	run := runCLIIn(t, home, dir, []string{"DOPPLER_PROJECT=web", "DOPPLER_CONFIG=prd"}, "proxy", "env", "--token", "dp.ct.login", "--api-host", server.URL)
	if run.code != 1 || !strings.Contains(run.stderr, "web/prd comes from the environment") ||
		!strings.Contains(run.stderr, "proxy configs add -p web -c prd, then ") || !strings.Contains(run.stderr, "proxy link web/prd, or pass --global") {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
	if len(api.tokenRequests) != 1 {
		t.Fatalf("%d service tokens were made, want only the one of web/dev", len(api.tokenRequests))
	}
	run = runCLIIn(t, home, dir, []string{"DOPPLER_PROJECT=web", "DOPPLER_CONFIG=dev"}, "proxy", "env")
	if run.code != 1 || !strings.Contains(run.stderr, "Proxy not running") || strings.Contains(run.stderr, "Linked") {
		t.Fatalf("proxy env with the global link's config exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	if _, ok := state.FindConfig("cfg-web-prd"); ok || len(state.Links) != 1 {
		t.Fatalf("configs = %+v, links = %+v, want only web/dev and the global link", state.Configs, state.Links)
	}

	// Once added, the config is refused with the link step alone.
	if run := addConfig(t, home, server.URL, "web", "prd"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	run = runCLIIn(t, home, dir, []string{"DOPPLER_PROJECT=web", "DOPPLER_CONFIG=prd"}, "proxy", "env")
	if run.code != 1 || !strings.Contains(run.stderr, "Run: ") || !strings.Contains(run.stderr, "proxy link web/prd, or pass --global") || strings.Contains(run.stderr, "configs add") {
		t.Fatalf("proxy env for an added config exited %d: %s", run.code, run.stderr)
	}
}

// With no config added, the one step is to add it, which also makes the global link.
func TestProxyEnvForAnEnvironmentSetupWithNoConfigAdded(t *testing.T) {
	home := t.TempDir()
	run := runCLIIn(t, home, linkedDir(t, "site"), []string{"DOPPLER_PROJECT=web", "DOPPLER_CONFIG=prd"}, "proxy", "env")
	if run.code != 1 || !strings.Contains(run.stderr, "web/prd comes from the environment") || !strings.HasSuffix(strings.TrimSpace(run.stderr), "proxy configs add -p web -c prd") {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
}

// A config renamed in Doppler since it was added is found by its ID when the
// environment names it by its new name, with a read and no add.
func TestProxyEnvFindsAConfigRenamedInDopplerFromTheEnvironment(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	api.add("web", "development", "cfg-web-dev", map[string]string{})
	dir := linkedDir(t, "site")
	renamed := []string{"DOPPLER_PROJECT=web", "DOPPLER_CONFIG=development"}
	run := runCLIIn(t, home, dir, renamed, "proxy", "env", "--token", "dp.ct.login", "--api-host", server.URL)
	if run.code != 1 || !strings.Contains(run.stderr, "Proxy not running") {
		t.Fatalf("proxy env exited %d, want the global link: %s", run.code, run.stderr)
	}
	if len(api.tokenRequests) != 1 || len(readState(t, home).Configs) != 1 {
		t.Fatalf("%d service tokens were made, configs = %+v", len(api.tokenRequests), readState(t, home).Configs)
	}
	// With no login to read it, it is refused.
	run = runCLIIn(t, home, dir, renamed, "proxy", "env")
	if run.code != 1 || !strings.Contains(run.stderr, "web/development comes from the environment") {
		t.Fatalf("proxy env with no login exited %d: %s", run.code, run.stderr)
	}
}

// A first run in a folder inside a set-up directory links the set-up directory, so
// every folder in it shares one link.
func TestProxyEnvLinksTheFolderTheSetupWasSavedFor(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	dir := linkedDir(t, "site")
	inside := filepath.Join(dir, "app")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	if run := runCLI(t, home, "configure", "set", "project=web", "config=dev", "--scope", dir); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	if run := runCLIIn(t, home, inside, nil, "proxy", "env"); !strings.Contains(run.stderr, "Linked "+dir+" to web/dev") {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
	if _, ok := readState(t, home).LinkAt(dir); !ok {
		t.Fatalf("links = %+v, want one for %s", readState(t, home).Links, dir)
	}
}

// A directory whose doppler setup no longer names its link's config is told so, with
// the commands that follow the setup, and keeps its link.
func TestProxyEnvSaysWhenTheSetupAndTheLinkDiffer(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	api.add("web", "prd", "cfg-web-prd", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	dir := linkedDir(t, "site")
	inside := filepath.Join(dir, "api")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	if run := runCLI(t, home, "configure", "set", "project=web", "config=dev", "--scope", dir); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	if run := runCLIIn(t, home, dir, nil, "proxy", "env"); !strings.Contains(run.stderr, "Linked "+dir) || strings.Contains(run.stderr, "set up for") {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
	link, _ := readState(t, home).LinkAt(dir)

	// The setup of the linked folder changes.
	if run := runCLI(t, home, "configure", "set", "config=prd", "--scope", dir); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	run := runCLIIn(t, home, dir, nil, "proxy", "env")
	if !strings.Contains(run.stderr, "This directory is set up for web/prd, and the link of "+dir+" uses web/dev") ||
		!strings.Contains(run.stderr, "proxy configs add -p web -c prd, then ") || !strings.Contains(run.stderr, "proxy use web/prd --link "+link.ID) {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}

	// A folder inside it gets a setup of its own.
	if run := addConfig(t, home, server.URL, "web", "prd"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "configure", "set", "config=dev", "--scope", dir); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "configure", "set", "project=web", "config=prd", "--scope", inside); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	run = runCLIIn(t, home, inside, nil, "proxy", "env")
	if !strings.Contains(run.stderr, "proxy link web/prd --dir "+inside) || strings.Contains(run.stderr, "configs add") {
		t.Fatalf("proxy env in the inner folder exited %d: %s", run.code, run.stderr)
	}
	if links := readState(t, home).Links; len(links) != 2 {
		t.Fatalf("links = %+v, want the global link and %s's, unchanged", links, dir)
	}
}

// With the proxy running, proxy env in a set-up directory with no link adds its config,
// links it, and prints that link's environment in the same call.
func TestProxyEnvServesANewSetupLinkAtOnce(t *testing.T) {
	home, apiURL, global, _ := runningProxy(t)
	globalEnv := proxyEnvJSON(t, home, "--global")
	dir := linkedDir(t, "web-prd")
	if run := runCLI(t, home, "configure", "set", "project=web", "config=prd", "--scope", dir); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	run := runCLIIn(t, home, dir, nil, "proxy", "env", "--format", "json", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code != 0 || !strings.Contains(run.stderr, "Added web/prd") || !strings.Contains(run.stderr, "Linked "+dir) {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
	var env map[string]string
	if err := json.Unmarshal([]byte(run.stdout), &env); err != nil {
		t.Fatalf("proxy env printed %q: %v", run.stdout, err)
	}
	link, ok := readState(t, home).LinkAt(dir)
	if !ok || link.Config != "cfg-web-prd" {
		t.Fatalf("links = %+v", readState(t, home).Links)
	}
	if !strings.Contains(env["HTTPS_PROXY"], link.Token) || strings.Contains(env["HTTPS_PROXY"], global.Token) {
		t.Fatalf("HTTPS_PROXY = %q, want the new link's token", env["HTTPS_PROXY"])
	}
	if !strings.HasPrefix(env["GITHUB_TOKEN"], "dp.mask.") || env["GITHUB_TOKEN"] == globalEnv["GITHUB_TOKEN"] {
		t.Fatalf("GITHUB_TOKEN = %q, global link's = %q, want a placeholder of the new link", env["GITHUB_TOKEN"], globalEnv["GITHUB_TOKEN"])
	}
}

func TestProxyEnvFindsASetupConfigRenamedInDoppler(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	// The same config, renamed in Doppler after it was added.
	api.add("web", "development", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	resolvedHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(resolvedHome, "web")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if run := runCLI(t, home, "configure", "set", "project=web", "config=development", "--scope", dir); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	run := runCLIIn(t, home, dir, nil, "proxy", "env", "--token", "dp.ct.login", "--api-host", server.URL)
	if run.code != 1 || !strings.Contains(run.stderr, "Proxy not running") || strings.Contains(run.stderr, "already added") {
		t.Fatalf("proxy env exited %d, want the not-running error: %s", run.code, run.stderr)
	}
	if link, ok := readState(t, home).LinkAt(dir); !ok || link.Config != "cfg-web-dev" {
		t.Fatalf("links = %+v, want the directory linked to the config under its old name", readState(t, home).Links)
	}
	if len(api.tokenRequests) != 1 {
		t.Fatalf("%d service tokens were created", len(api.tokenRequests))
	}
}

func TestProxyEnvRetriesTheCleanupRecordsWhenItAddsAConfig(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	api.add("web", "prd", "cfg-web-prd", map[string]string{})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	state.Cleanup = []proxy.CleanupEntry{{ConfigID: "cfg-old", WorkplaceSlug: "wp-1", Project: "web", Config: "old", TokenSlug: "tok-old"}}
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	resolvedHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(resolvedHome, "web-prd")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if run := runCLI(t, home, "configure", "set", "project=web", "config=prd", "--scope", dir); run.code != 0 {
		t.Fatalf("configure set exited %d: %s", run.code, run.stderr)
	}
	runCLIIn(t, home, dir, nil, "proxy", "env", "--token", "dp.ct.login", "--api-host", server.URL)
	if strings.Join(api.revoked, ",") != "tok-old" {
		t.Fatalf("revoked %v, want the kept token", api.revoked)
	}
}

func TestProxyEnvCAPathWritesTheWholeBundleToMount(t *testing.T) {
	home, _, link, _ := runningProxy(t)
	run := runCLI(t, home, "proxy", "env", "--format", "json", "--ca-path", "/run/doppler/ca.pem")
	if run.code != 0 {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
	bundle := proxy.ContainerBundlePath(link.ID)
	if !strings.Contains(run.stderr, "Mount "+bundle+" at /run/doppler/ca.pem") {
		t.Fatalf("proxy env did not say what to mount: %s", run.stderr)
	}
	data, err := os.ReadFile(bundle)
	if err != nil {
		t.Fatal(err)
	}
	proxyCA, _ := os.ReadFile(filepath.Join(proxyRoot(home), "ca.crt"))
	if !strings.Contains(string(data), strings.TrimSpace(string(proxyCA))) {
		t.Fatal("the bundle does not hold the proxy's CA")
	}
	if n := strings.Count(string(data), "BEGIN CERTIFICATE"); n < 2 {
		t.Fatalf("the bundle holds %d certificate, want this machine's roots too", n)
	}
	if info, _ := os.Stat(bundle); info.Mode().Perm() != 0o600 {
		t.Fatalf("bundle mode %o", info.Mode().Perm())
	}
}

func TestProxyEnvCAPathBundleHoldsTheUsersNodeRoots(t *testing.T) {
	home, _, link, _ := runningProxy(t)
	corp := `-----BEGIN CERTIFICATE-----
corp-root
-----END CERTIFICATE-----
`
	corpPath := filepath.Join(t.TempDir(), "corp.pem")
	if err := os.WriteFile(corpPath, []byte(corp), 0o600); err != nil {
		t.Fatal(err)
	}
	run := runCLIIn(t, home, home, []string{"NODE_EXTRA_CA_CERTS=" + corpPath}, "proxy", "env", "--format", "json", "--ca-path", "/run/doppler/ca.pem")
	if run.code != 0 {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
	data, _ := os.ReadFile(proxy.ContainerBundlePath(link.ID))
	if !strings.Contains(string(data), "corp-root") {
		t.Fatal("the bundle left out the user's NODE_EXTRA_CA_CERTS roots")
	}
}

// shellSpecialValue holds each character a shell reads specially inside double quotes,
// a single quote and a line break.
const shellSpecialValue = "a $(echo ran) `echo ran` $HOME 'single' \"double\"\nsecond line \\ end"

// runningProxyPassingByValue is runningProxy with MODEL_KEY, which holds
// shellSpecialValue, and LEADING_EQUALS, which zsh would expand unquoted, passed by
// value.
func runningProxyPassingByValue(t *testing.T) (home string) {
	t.Helper()
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev", "MODEL_KEY": shellSpecialValue, "LEADING_EQUALS": "=ls"})
	home = t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "policy", "set", "web/dev", "pass_by_value", "MODEL_KEY,LEADING_EQUALS"); run.code != 0 {
		t.Fatalf("policy set exited %d: %s", run.code, run.stderr)
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	link := readState(t, home).Links[0]
	waitUntil(t, "the passed value in the link's env file", func() bool {
		env, _ := os.ReadFile(proxy.LinkEnvPath(link.ID))
		return strings.Contains(string(env), "MODEL_KEY=") && strings.Contains(string(env), "LEADING_EQUALS=")
	})
	return home
}

// The env format is read with eval or source, so each variable must reach a child
// process, and no value may run as a command or expand.
func TestProxyEnvFormatEvalsToExportedLiteralValues(t *testing.T) {
	home := runningProxyPassingByValue(t)
	want := proxyEnvJSON(t, home)
	if want["MODEL_KEY"] != shellSpecialValue {
		t.Fatalf("MODEL_KEY = %q, want the value passed by value", want["MODEL_KEY"])
	}
	printed := runCLI(t, home, "proxy", "env")
	if printed.code != 0 {
		t.Fatalf("proxy env exited %d: %s", printed.code, printed.stderr)
	}
	shells := []string{"sh"}
	for _, shell := range []string{"bash", "zsh"} {
		if _, err := exec.LookPath(shell); err == nil {
			shells = append(shells, shell)
		}
	}
	for _, shell := range shells {
		for name, value := range want {
			child := exec.Command(shell, "-c", `eval "$1"; sh -c 'printenv "$0"' "$2"`, "sh", printed.stdout, name)
			child.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=/nowhere"}
			got, err := child.Output()
			if err != nil || string(got) != value+"\n" {
				t.Errorf("a child of %s after eval sees %s = %q (%v), want %q", shell, name, got, err, value)
			}
		}
	}
}

// A variable the run leaves out, such as the user's own DOPPLER_TOKEN when the link
// has no placeholder for it, is unset by the env format, so eval does not leave it.
func TestProxyEnvFormatUnsetsTheTokenTheRunLeavesOut(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	envPath := proxy.LinkEnvPath(readState(t, home).Links[0].ID)
	var env []byte
	waitUntil(t, "the link's env file", func() bool {
		env, _ = os.ReadFile(envPath)
		return strings.Contains(string(env), "\nDOPPLER_TOKEN=")
	})
	// The proxy leaves DOPPLER_TOKEN out of the env file of a link whose service token
	// it cannot read. Without that token the config is not served at all, so the line
	// is taken out here instead.
	lines := slices.DeleteFunc(strings.SplitAfter(string(env), "\n"), func(line string) bool {
		return strings.HasPrefix(line, "DOPPLER_TOKEN=")
	})
	if err := proxy.WriteFileAtomic(envPath, []byte(strings.Join(lines, ""))); err != nil {
		t.Fatal(err)
	}
	login := "DOPPLER_TOKEN=dp.ct.users-login"
	printed := runCLIIn(t, home, home, []string{login}, "proxy", "env")
	if printed.code != 0 || !strings.Contains(printed.stdout, "unset DOPPLER_TOKEN\n") {
		t.Fatalf("proxy env exited %d, printed %q: %s", printed.code, printed.stdout, printed.stderr)
	}
	child := exec.Command("sh", "-c", `eval "$1"; sh -c 'printenv DOPPLER_TOKEN'`, "sh", printed.stdout)
	child.Env = []string{"PATH=" + os.Getenv("PATH"), login}
	if got, err := child.Output(); err == nil || len(got) != 0 {
		t.Fatalf("a child of a shell that ran eval sees DOPPLER_TOKEN = %q, want it unset", got)
	}
}

// An entry of the env file whose name is not a variable name, as a hand edit can leave,
// is not printed, so eval runs no shell text from it.
func TestProxyEnvSkipsANameThatIsNotAVariableName(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	envPath := proxy.LinkEnvPath(readState(t, home).Links[0].ID)
	var env []byte
	waitUntil(t, "the link's env file", func() bool {
		env, _ = os.ReadFile(envPath)
		return strings.Contains(string(env), "\nGITHUB_TOKEN=")
	})
	edited := string(env) + "$(touch pwned)='x'\nA-B='y'\n1ST='z'\nHAND_ADDED='kept'\n"
	if err := proxy.WriteFileAtomic(envPath, []byte(edited)); err != nil {
		t.Fatal(err)
	}
	printed := runCLI(t, home, "proxy", "env")
	if printed.code != 0 {
		t.Fatalf("proxy env exited %d: %s", printed.code, printed.stderr)
	}
	for _, name := range []string{"$(touch pwned)", "A-B", "1ST"} {
		if strings.Contains(printed.stdout, name) {
			t.Errorf("proxy env printed the entry %s:\n%s", name, printed.stdout)
		}
	}
	if !strings.Contains(printed.stdout, "export HAND_ADDED=kept\n") || !strings.Contains(printed.stdout, "export GITHUB_TOKEN=") {
		t.Errorf("proxy env left out a valid name:\n%s", printed.stdout)
	}
	dir := t.TempDir()
	child := exec.Command("sh", "-c", `eval "$1"`, "sh", printed.stdout)
	child.Dir = dir
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("eval of proxy env failed: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(dir, "pwned")); !os.IsNotExist(err) {
		t.Error("eval of proxy env ran shell text from the env file")
	}
	if vars := proxyEnvJSON(t, home); vars["HAND_ADDED"] != "kept" || vars["A-B"] != "" {
		t.Errorf("proxy env --format json gives %v", vars)
	}
}

// docker --env-file reads one variable per line, so a value with a line break cannot
// be written for it.
func TestProxyEnvDockerFormatRefusesALineBreak(t *testing.T) {
	home := runningProxyPassingByValue(t)
	run := runCLI(t, home, "proxy", "env", "--format", "docker")
	if run.code != 1 || run.stdout != "" || !strings.Contains(run.stderr, "MODEL_KEY") || !strings.Contains(run.stderr, "--format env or json") {
		t.Fatalf("proxy env --format docker exited %d, printed %q: %s", run.code, run.stdout, run.stderr)
	}
}
