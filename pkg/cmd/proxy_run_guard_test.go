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
	"slices"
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
		{"configure", nil},
		{"configure get", []string{"token", "--plain"}},
		{"configure set", []string{"api-host=https://example.com"}},
		{"configure unset", []string{"api-host"}},
		{"configure reset", []string{"--yes"}},
		{"configure debug", nil},
		{"configure options", nil},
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

// Inside a run, proxy run in a linked folder under the folder the run started in gives
// its command that folder's link and placeholders, in place of the start link's. Any
// other folder gets the start link.
func TestInsideAProxyRunAFolderUnderTheStartGetsItsOwnLink(t *testing.T) {
	home, apiURL, _, _ := runningProxy(t)
	if run := addConfig(t, home, apiURL, "web", "prd"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	start := linkedDir(t, "server")
	nested := filepath.Join(start, "tokens-server")
	plain := filepath.Join(start, "docs")
	outside := linkedDir(t, "elsewhere")
	for _, dir := range []string{nested, plain} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	startLink := linkJSON(t, home, "proxy", "link", "web/dev", "--dir", start)
	nestedLink := linkJSON(t, home, "proxy", "link", "web/prd", "--dir", nested)
	outsideLink := linkJSON(t, home, "proxy", "link", "web/prd", "--dir", outside)
	for _, id := range []string{startLink.ID, nestedLink.ID, outsideLink.ID} {
		waitForEnvFile(t, id, "GITHUB_TOKEN=")
	}

	// The outer run marks its command with the folder and link it started with.
	out := filepath.Join(t.TempDir(), "env")
	script := `printf '%s\n%s\n' "$` + proxyRunStartDirEnv + `" "$` + proxyRunStartLinkEnv + `" > "$0"`
	if run := runCLIIn(t, home, start, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c", script, out); run.code != 0 {
		t.Fatalf("proxy run exited %d: %s", run.code, run.stderr)
	}
	if got, _ := os.ReadFile(out); string(got) != start+"\n"+startLink.ID+"\n" {
		t.Fatalf("the command was given %q, want the start folder and link", got)
	}

	tokenOf := func(id string) string {
		link, _ := readState(t, home).FindLink(id)
		return link.Token
	}
	outer := map[string]string{}
	for _, entry := range proxy.ParseAgentEnv(waitForEnvFile(t, startLink.ID, "GITHUB_TOKEN=")) {
		name, value, _ := strings.Cut(entry, "=")
		outer[name] = value
	}
	inRun := []string{
		proxyRunMarkEnv + "=" + startLink.ID,
		proxyRunStartDirEnv + "=" + start,
		proxyRunStartLinkEnv + "=" + startLink.ID,
		"GITHUB_TOKEN=" + outer["GITHUB_TOKEN"],
		"DOPPLER_TOKEN=" + outer["DOPPLER_TOKEN"],
	}
	for _, tc := range []struct {
		name, dir string
		env       []string
		want      proxyLinkDetailView
	}{
		{"the start folder", start, inRun, startLink},
		{"a folder under the start with no link", plain, inRun, startLink},
		{"a linked folder under the start", nested, inRun, nestedLink},
		{"a folder inside a linked folder under the start", nested, inRun, nestedLink},
		{"a linked folder outside the start", outside, inRun, startLink},
		{"the start folder from a command moved to the nested link", start, append(slices.Clone(inRun), proxyRunMarkEnv+"="+nestedLink.ID), startLink},
		{"a linked folder under the start, for a run with no start folder", nested, inRun[:1], startLink},
	} {
		if tc.name == "a folder inside a linked folder under the start" {
			tc.dir = filepath.Join(nested, "src")
			if err := os.MkdirAll(tc.dir, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		out := filepath.Join(t.TempDir(), "env")
		run := runCLIIn(t, home, tc.dir, tc.env, "proxy", "run", "--no-ca-trust", "--", "sh", "-c",
			`printf '%s\n%s\n%s\n' "$`+proxyRunMarkEnv+`" "$GITHUB_TOKEN" "$HTTPS_PROXY" > "$0"`, out)
		if run.code != 0 {
			t.Fatalf("%s: proxy run exited %d: %s", tc.name, run.code, run.stderr)
		}
		got, _ := os.ReadFile(out)
		lines := strings.Split(string(got), "\n")
		want := map[string]string{}
		for _, entry := range proxy.ParseAgentEnv(waitForEnvFile(t, tc.want.ID, "GITHUB_TOKEN=")) {
			name, value, _ := strings.Cut(entry, "=")
			want[name] = value
		}
		if len(lines) < 3 || lines[0] != tc.want.ID || lines[1] != want["GITHUB_TOKEN"] || !strings.Contains(lines[2], ":"+tokenOf(tc.want.ID)+"@") {
			t.Errorf("%s: the command got %q, want link %s with its GITHUB_TOKEN placeholder", tc.name, got, tc.want.ID)
		}
	}

	// A folder outside the start keeps today's refusal of --dir and --link.
	run := runCLIIn(t, home, start, inRun, "proxy", "run", "--no-ca-trust", "--dir", outside, "--", "true")
	if run.code != 1 || !strings.Contains(run.stderr, "proxy run --dir "+outside+"` "+notAvailable) {
		t.Errorf("proxy run --dir outside the start: exit %d, stderr %q, want the refusal", run.code, run.stderr)
	}
	run = runCLIIn(t, home, start, inRun, "proxy", "run", "--no-ca-trust", "--link", outsideLink.ID, "--", "true")
	if run.code != 1 || !strings.Contains(run.stderr, "proxy run --link "+outsideLink.ID+"` "+notAvailable) {
		t.Errorf("proxy run --link outside the start: exit %d, stderr %q, want the refusal", run.code, run.stderr)
	}
}

// A command moved to another link inside a run gets none of the start link's
// placeholders, which the proxy refuses on any other link.
func TestInsideAProxyRunACommandMovedToAFolderLinkLosesTheStartPlaceholders(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev", "STRIPE_KEY": "sk_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd"})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	start := linkedDir(t, "server")
	nested := filepath.Join(start, "tokens-server")
	if err := os.Mkdir(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	startLink := linkJSON(t, home, "proxy", "link", "web/dev", "--dir", start)
	nestedLink := linkJSON(t, home, "proxy", "link", "web/prd", "--dir", nested)
	outer := map[string]string{}
	for _, entry := range proxy.ParseAgentEnv(waitForEnvFile(t, startLink.ID, "STRIPE_KEY=")) {
		name, value, _ := strings.Cut(entry, "=")
		outer[name] = value
	}
	waitForEnvFile(t, nestedLink.ID, "GITHUB_TOKEN=")
	inRun := []string{
		proxyRunMarkEnv + "=" + startLink.ID,
		proxyRunStartDirEnv + "=" + start,
		proxyRunStartLinkEnv + "=" + startLink.ID,
		"STRIPE_KEY=" + outer["STRIPE_KEY"],
		"MY_OWN=kept",
	}
	run := runCLIIn(t, home, nested, inRun, "proxy", "env", "--format", "json")
	if run.code != 0 {
		t.Fatalf("proxy env exited %d: %s", run.code, run.stderr)
	}
	if strings.Contains(run.stdout, outer["STRIPE_KEY"]) {
		t.Errorf("proxy env in the nested folder kept the start link's STRIPE_KEY:\n%s", run.stdout)
	}
	if run := runCLIIn(t, home, nested, inRun, "proxy", "env"); !strings.Contains(run.stdout, "unset STRIPE_KEY\n") || strings.Contains(run.stdout, "unset MY_OWN") {
		t.Errorf("proxy env in the nested folder does not unset only the start link's placeholders:\n%s", run.stdout)
	}
}
