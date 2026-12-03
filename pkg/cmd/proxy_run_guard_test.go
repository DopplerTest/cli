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
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DopplerHQ/cli/pkg/proxy"
)

const notAvailable = "is not available inside a proxy run. Run it in your own terminal, one that was not set up with proxy env"

func TestProxyRunMarksTheCommandWithItsLink(t *testing.T) {
	home, _, link, _ := runningProxy(t)
	if got := proxyEnvJSON(t, home)[proxyRunMarkEnv]; got != link.ID {
		t.Errorf("proxy env --format json gives %s=%q, want the link's ID %q", proxyRunMarkEnv, got, link.ID)
	}
	if run := runCLI(t, home, "proxy", "env"); !strings.Contains(run.stdout, "export "+proxyRunMarkEnv+"="+link.ID+"\n") {
		t.Errorf("proxy env does not export %s=%s:\n%s", proxyRunMarkEnv, link.ID, run.stdout)
	}
	out := filepath.Join(t.TempDir(), "mark")
	run := runCLIIn(t, home, home, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c", `printf %s "$`+proxyRunMarkEnv+`" > "$0"`, out)
	if run.code != 0 {
		t.Fatalf("proxy run exited %d: %s", run.code, run.stderr)
	}
	if got, _ := os.ReadFile(out); string(got) != link.ID {
		t.Errorf("the command was given %s=%q, want %q", proxyRunMarkEnv, got, link.ID)
	}
}

// A tool started by proxy run that runs the CLI to change the proxy is refused, and
// told to ask for it to be run elsewhere.
func TestAToolInsideAProxyRunCannotChangeTheProxy(t *testing.T) {
	home, _, _, _ := runningProxy(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "stderr")
	before := readState(t, home)
	run := runCLIIn(t, home, home, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c",
		`"$0" --config-dir "$1" proxy use web/prd 2> "$2"`, self, filepath.Join(home, ".doppler"), out)
	if run.code != 1 {
		t.Fatalf("proxy use inside proxy run exited %d, want 1: %s", run.code, run.stderr)
	}
	if stderr, _ := os.ReadFile(out); !strings.Contains(string(stderr), "proxy use` "+notAvailable) {
		t.Errorf("stderr = %q, want the refusal", stderr)
	}
	if after := readState(t, home); after.GlobalLink != before.GlobalLink || len(after.Configs) != len(before.Configs) {
		t.Errorf("the state changed: %+v, was %+v", after, before)
	}
}

func TestInsideAProxyRunTheCLIRefusesCommandsThatChangeTheProxyOrTheLogin(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	link := readState(t, home).Links[0]
	dir := t.TempDir()
	before := filesUnder(t, filepath.Join(home, ".doppler"))
	mark := []string{proxyRunMarkEnv + "=" + link.ID}

	for _, tc := range []struct {
		command string
		args    []string
	}{
		{"proxy configs add", []string{"-p", "web", "-c", "prd", "--token", "dp.ct.login", "--api-host", server.URL}},
		{"proxy configs remove", []string{"web/dev"}},
		{"proxy configs rotate", []string{"web/dev"}},
		{"proxy configs names", []string{"web/dev"}},
		{"proxy bindings", []string{"web/dev"}},
		{"proxy rules add", []string{"web/dev", "GITHUB_TOKEN", "--host", "api.github.com"}},
		{"proxy rules allow-once", []string{"web/dev", "GITHUB_TOKEN", "--host", "api.github.com"}},
		{"proxy rules deny", []string{"web/dev", "GITHUB_TOKEN", "--host", "api.github.com"}},
		{"proxy rules remove", []string{"web/dev", "GITHUB_TOKEN", "--host", "api.github.com"}},
		{"proxy policy set", []string{"web/dev", "unbound", "trust-first-use"}},
		{"proxy settings set", []string{"passthrough", "example.com"}},
		{"proxy link", []string{"web/dev", "--dir", dir}},
		{"proxy unlink", []string{"--dir", dir}},
		{"proxy use", []string{"web/dev"}},
		{"proxy start", nil},
		{"proxy stop", nil},
		{"proxy untrust", nil},
		{"login", nil},
		{"login revoke", nil},
		{"logout", nil},
		{"setup", []string{"-p", "web", "-c", "dev", "--no-interactive"}},
	} {
		run := runCLIIn(t, home, home, mark, append(strings.Fields(tc.command), tc.args...)...)
		if run.code != 1 || !strings.Contains(run.stderr, " "+tc.command+"` "+notAvailable) {
			t.Errorf("%s: exit %d, stderr %q, want exit 1 and the refusal", tc.command, run.code, run.stderr)
		}
	}
	if after := filesUnder(t, filepath.Join(home, ".doppler")); !maps.Equal(after, before) {
		t.Error("a refused command changed the files under .doppler")
	}
}

func TestInsideAProxyRunTheCLIStillRunsCommandsThatRead(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	mark := []string{proxyRunMarkEnv + "=" + readState(t, home).Links[0].ID}
	for _, args := range [][]string{
		{"proxy", "status"},
		{"proxy", "notes"},
		{"proxy", "links"},
		{"proxy", "events"},
		{"proxy", "configs", "list"},
		{"proxy", "policy", "get", "web/dev"},
		{"proxy", "settings", "get"},
		{"proxy", "use", "--help"},
	} {
		if run := runCLIIn(t, home, home, mark, args...); run.code != 0 || strings.Contains(run.stderr, "inside a proxy run") {
			t.Errorf("%v: exit %d, stderr %q", args, run.code, run.stderr)
		}
	}
}

// proxy env and proxy run inside a run serve the run's own link, wherever the tool
// runs them, and refuse to name another.
func TestInsideAProxyRunEnvAndRunServeOnlyTheRunsLink(t *testing.T) {
	home, apiURL, global, address := runningProxy(t)
	if run := addConfig(t, home, apiURL, "web", "prd"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	dir := linkedDir(t)
	if run := runCLI(t, home, "proxy", "link", "web/prd", "--dir", dir); run.code != 0 {
		t.Fatalf("proxy link exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	prd, ok := state.LinkFor(dir)
	if !ok {
		t.Fatal("no link for the directory")
	}
	waitForEnvFile(t, prd.ID, "GITHUB_TOKEN=")
	linksBefore := len(state.Links)

	envIn := func(mark, workDir string, args ...string) cliRun {
		return runCLIIn(t, home, workDir, []string{proxyRunMarkEnv + "=" + mark}, append([]string{"proxy", "env", "--format", "json"}, args...)...)
	}
	proxyOf := func(link proxy.LinkEntry) string {
		return `"HTTPS_PROXY": "http://doppler:` + link.Token + "@" + address + `"`
	}

	// In the linked directory, the global link's run still gets the global link.
	if run := envIn(global.ID, dir); run.code != 0 || !strings.Contains(run.stdout, proxyOf(global)) {
		t.Errorf("proxy env in the linked directory: exit %d, stdout %q, stderr %q, want the global link", run.code, run.stdout, run.stderr)
	}
	if run := envIn(global.ID, home, "--global"); run.code != 0 || !strings.Contains(run.stdout, proxyOf(global)) {
		t.Errorf("proxy env --global for the global link's run: exit %d, stderr %q", run.code, run.stderr)
	}
	if run := envIn(prd.ID, home, "--link", prd.ID); run.code != 0 || !strings.Contains(run.stdout, proxyOf(*prd)) {
		t.Errorf("proxy env --link for the run's own link: exit %d, stderr %q", run.code, run.stderr)
	}
	for _, tc := range []struct {
		mark    string
		args    []string
		refusal string
	}{
		{global.ID, []string{"--link", prd.ID}, "proxy env --link " + prd.ID + "` "},
		{global.ID, []string{"--dir", dir}, "proxy env --dir " + dir + "` "},
		{prd.ID, []string{"--global"}, "proxy env --global` "},
	} {
		if run := envIn(tc.mark, home, tc.args...); run.code != 1 || !strings.Contains(run.stderr, tc.refusal+notAvailable) {
			t.Errorf("%v inside the run of %s: exit %d, stderr %q, want the refusal", tc.args, tc.mark, run.code, run.stderr)
		}
	}
	run := runCLIIn(t, home, home, []string{proxyRunMarkEnv + "=" + global.ID}, "proxy", "run", "--no-ca-trust", "--link", prd.ID, "--", "true")
	if run.code != 1 || !strings.Contains(run.stderr, "proxy run --link "+prd.ID+"` "+notAvailable) {
		t.Errorf("proxy run --link for another link: exit %d, stderr %q, want the refusal", run.code, run.stderr)
	}
	if got := len(readState(t, home).Links); got != linksBefore {
		t.Errorf("%d links after, %d before", got, linksBefore)
	}
}

// Inside a proxy run the CLI sends the DOPPLER_TOKEN of its environment and no other:
// not the user's saved login, and not a token given by flag.
func TestInsideAProxyRunTheCLISendsOnlyTheEnvironmentsToken(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent = append(sent, r.Header.Get("Authorization"))
		mu.Unlock()
		writeJSON(w, map[string]any{"workplace": map[string]any{"name": "Acme", "slug": "wp-1"}, "type": "personal"})
	}))
	t.Cleanup(server.Close)
	takeSent := func() []string {
		mu.Lock()
		defer mu.Unlock()
		taken := sent
		sent = nil
		return taken
	}
	home := t.TempDir()
	saved := "scoped:\n  /:\n    token: dp.ct.saved-login\n    api-host: " + server.URL + "\n"
	if err := os.MkdirAll(filepath.Join(home, ".doppler"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".doppler", ".doppler.yaml"), []byte(saved), 0o600); err != nil {
		t.Fatal(err)
	}
	mark := proxyRunMarkEnv + "=lnk_test"

	// Outside a run, me sends the saved login.
	if run := runCLIIn(t, home, home, nil, "me"); run.code != 0 || !equalStrings(takeSent(), "Bearer dp.ct.saved-login") {
		t.Fatalf("me outside a run: exit %d, stderr %q", run.code, run.stderr)
	}
	if run := runCLIIn(t, home, home, []string{mark, "DOPPLER_TOKEN=dp.st.given"}, "me"); run.code != 0 || !equalStrings(takeSent(), "Bearer dp.st.given") {
		t.Errorf("me with the environment's token: exit %d, stderr %q", run.code, run.stderr)
	}
	for _, tc := range []struct {
		name string
		env  []string
		args []string
	}{
		{"no DOPPLER_TOKEN, so the saved login", []string{mark}, []string{"me"}},
		{"a token by flag", []string{mark, "DOPPLER_TOKEN=dp.st.given"}, []string{"me", "--token", "dp.ct.other"}},
		{"--no-read-env", []string{mark, "DOPPLER_TOKEN=dp.st.given"}, []string{"me", "--no-read-env"}},
	} {
		run := runCLIIn(t, home, home, tc.env, tc.args...)
		if run.code != 1 || !strings.Contains(run.stderr, "Inside a proxy run, the CLI sends no Doppler token but the DOPPLER_TOKEN of its environment. Run `") {
			t.Errorf("%s: exit %d, stderr %q, want the refusal", tc.name, run.code, run.stderr)
		}
		if got := takeSent(); len(got) > 0 {
			t.Errorf("%s: sent %q", tc.name, got)
		}
	}
}

func equalStrings(got []string, want ...string) bool {
	return strings.Join(got, "\n") == strings.Join(want, "\n")
}

// filesUnder maps each file under root to its content.
func filesUnder(t *testing.T, root string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		files[path] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
