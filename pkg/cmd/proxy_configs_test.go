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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/DopplerHQ/cli/pkg/proxy"
)

// fakeDoppler is the part of the Doppler API the proxy commands call. Each config in
// configs is keyed by "<project>/<config>" and served under its own service token.
type fakeDoppler struct {
	mu      sync.Mutex
	configs map[string]*fakeConfig
	// tokenRequests are the bodies of the service token requests.
	tokenRequests []map[string]any
	// secretRequests are the secrets requests, by URL and Authorization header.
	secretRequests []string
	// revoked are the slugs of the service tokens deleted.
	revoked []string
	// revokedByToken are the tokens revoked through /v3/auth/revoke.
	revokedByToken []string
	// failRevoke makes every token deletion fail.
	failRevoke bool
	// minted are the slugs of the service tokens created.
	minted []string
	// audit, when set, runs at each request with its path and the slug a token
	// deletion names, or "" for any other request.
	audit func(path, revoking string)
}

type fakeConfig struct {
	id      string
	secrets map[string]string
	tokens  []string
	// slugs are the slugs of tokens, in the same order.
	slugs []string
	// tokenSlug, when set, is the slug of each token minted in place of one made from id.
	tokenSlug string
}

// serviceToken is the config and slug of a service token that is not revoked.
func (f *fakeDoppler) serviceToken(token string) (key string, c *fakeConfig, slug string, ok bool) {
	for key, c := range f.configs {
		if i := slices.Index(c.tokens, token); i >= 0 {
			if slices.Contains(f.revoked, c.slugs[i]) || slices.Contains(f.revokedByToken, token) {
				return "", nil, "", false
			}
			return key, c, c.slugs[i], true
		}
	}
	return "", nil, "", false
}

func newFakeDoppler(t *testing.T) (*fakeDoppler, *httptest.Server) {
	t.Helper()
	f := &fakeDoppler{configs: map[string]*fakeConfig{}}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)
	liveFakes = append(liveFakes, f)
	t.Cleanup(func() { liveFakes = slices.DeleteFunc(liveFakes, func(other *fakeDoppler) bool { return other == f }) })
	return f, server
}

// liveFakes are the fake APIs of the running test.
var liveFakes []*fakeDoppler

// settle takes and releases the fake's lock, which orders the test's own reads and
// writes of the fake against its server, since the race detector cannot see the order
// through the child process. Before a CLI run, it orders what the test did before the
// run's requests. The fake answers a request only after it releases the lock, so after
// the run has exited, it orders every change the run made before the test reads it.
func (f *fakeDoppler) settle() {
	f.mu.Lock()
	defer f.mu.Unlock()
}

func (f *fakeDoppler) add(project, config, id string, secrets map[string]string) *fakeConfig {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := &fakeConfig{id: id, secrets: secrets}
	f.configs[project+"/"+config] = c
	return c
}

// rename gives a config new names, as a rename in Doppler does. Its ID and tokens stay.
func (f *fakeDoppler) rename(from, to string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configs[to] = f.configs[from]
	delete(f.configs, from)
}

// setFailRevoke makes every token deletion fail, or stops that. Tests change it while
// the server runs, so it takes the lock that ServeHTTP reads it under.
func (f *fakeDoppler) setFailRevoke(fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failRevoke = fail
}

func (f *fakeDoppler) setSecret(project, config, name, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.configs[project+"/"+config].secrets[name] = value
}

func (f *fakeDoppler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if f.audit != nil && r.URL.Path != "/v3/configs/config/tokens/token" {
		f.audit(r.URL.Path, "")
	}
	switch r.URL.Path {
	case "/v3/me":
		if strings.HasPrefix(auth, "dp.st.") {
			// A service token gets its own slug, and one that is revoked gets a 401.
			_, _, slug, ok := f.serviceToken(auth)
			if !ok {
				writeAPIError(w, http.StatusUnauthorized, "Invalid Service token")
				return
			}
			writeJSON(w, map[string]any{"workplace": map[string]any{"name": "Acme", "slug": "wp-1"}, "type": "service_token", "slug": slug})
			return
		}
		writeJSON(w, map[string]any{"workplace": map[string]any{"name": "Acme", "slug": "wp-1"}, "type": "personal"})
	case "/v3/configs/config":
		// A service token reads its own config, with no name sent, and one that is
		// revoked gets a 401.
		if strings.HasPrefix(auth, "dp.st.") {
			key, c, _, ok := f.serviceToken(auth)
			if !ok {
				writeAPIError(w, http.StatusUnauthorized, "Invalid Service token")
				return
			}
			project, config, _ := strings.Cut(key, "/")
			writeJSON(w, map[string]any{"config": map[string]any{"name": config, "project": project, "slug": c.id}})
			return
		}
		c, ok := f.configs[q.Get("project")+"/"+q.Get("config")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, map[string]any{"messages": []string{"Could not find requested config"}, "success": false})
			return
		}
		writeJSON(w, map[string]any{"config": map[string]any{"name": q.Get("config"), "project": q.Get("project"), "slug": c.id}})
	case "/v3/configs/config/tokens":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.tokenRequests = append(f.tokenRequests, body)
		key := q.Get("project") + "/" + q.Get("config")
		c := f.configs[key]
		token := "dp.st." + q.Get("config") + ".svc" + string(rune('a'+len(c.tokens)))
		for _, other := range f.configs {
			if slices.Contains(other.tokens, token) {
				// A config that took a renamed config's name gets tokens of its own.
				token += "." + c.id
			}
		}
		c.tokens = append(c.tokens, token)
		slug := "tok-" + c.id
		if len(c.tokens) > 1 {
			slug += fmt.Sprintf("-%d", len(c.tokens))
		}
		if c.tokenSlug != "" {
			slug = c.tokenSlug
		}
		c.slugs = append(c.slugs, slug)
		f.minted = append(f.minted, slug)
		writeJSON(w, map[string]any{"token": map[string]any{"name": body["name"], "key": token, "slug": slug, "access": "read"}})
	case "/v3/configs/config/tokens/token":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.audit != nil {
			f.audit(r.URL.Path, fmt.Sprint(body["slug"]))
		}
		if f.failRevoke {
			w.WriteHeader(http.StatusInternalServerError)
			writeJSON(w, map[string]any{"messages": []string{"try again"}, "success": false})
			return
		}
		// A token this API minted is deleted under the names its config has now, once.
		// Like Doppler, a config that is not found gets a 404, and a slug the named
		// config does not have gets a 400.
		slug := fmt.Sprint(body["slug"])
		c, ok := f.configs[q.Get("project")+"/"+q.Get("config")]
		if slices.Contains(f.minted, slug) {
			if !ok {
				writeAPIError(w, http.StatusNotFound, "Could not find requested config '"+q.Get("config")+"'")
				return
			}
			if !slices.Contains(c.slugs, slug) || slices.Contains(f.revoked, slug) {
				writeAPIError(w, http.StatusBadRequest, "Invalid service token.")
				return
			}
		}
		f.revoked = append(f.revoked, fmt.Sprint(body["slug"]))
		writeJSON(w, map[string]any{"success": true})
	case "/v3/auth/revoke":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.revokedByToken = append(f.revokedByToken, fmt.Sprint(body["token"]))
		writeJSON(w, map[string]any{"success": true})
	case "/v3/configs/config/secrets":
		f.secretRequests = append(f.secretRequests, r.URL.RawQuery+" "+auth)
		for key, c := range f.configs {
			if !slices.Contains(c.tokens, auth) {
				continue
			}
			project, config, _ := strings.Cut(key, "/")
			secrets := map[string]any{
				"DOPPLER_PROJECT": map[string]any{"raw": project, "computed": project},
				"DOPPLER_CONFIG":  map[string]any{"raw": config, "computed": config},
			}
			for name, value := range c.secrets {
				secrets[name] = map[string]any{"raw": value, "computed": value}
			}
			writeJSON(w, map[string]any{"success": true, "secrets": secrets})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		writeJSON(w, map[string]any{"messages": []string{"Invalid auth token"}, "success": false})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// auditTokens checks the proxy state on disk at each request to the fake API, which is
// what a crash at that moment would leave. It returns each moment the state held a live
// service token that no config uses and no cleanup record keeps, a revoke named a token
// the state did not keep for cleanup, or a token was minted outside the write lock.
func auditTokens(api *fakeDoppler) *[]string {
	var problems []string
	api.mu.Lock()
	defer api.mu.Unlock()
	api.audit = func(path, revoking string) {
		if path == "/v3/configs/config/tokens" {
			// A token is minted only while the CLI holds the write lock, so a command
			// stopped while it waits for the lock has minted nothing.
			if held, known := writeLockHeld(); known && !held {
				problems = append(problems, "a token was minted outside the write lock")
			}
		}
		state, err := proxy.LoadState()
		if err != nil {
			problems = append(problems, err.Error())
			return
		}
		used, kept := map[string]bool{}, map[string]bool{}
		for _, c := range state.Configs {
			used[c.TokenSlug] = true
		}
		for _, rec := range state.Cleanup {
			kept[rec.TokenSlug] = true
		}
		for _, slug := range api.minted {
			if !used[slug] && !kept[slug] && !slices.Contains(api.revoked, slug) {
				problems = append(problems, slug+" is live, unused and has no cleanup record")
			}
		}
		if revoking != "" && (used[revoking] || !kept[revoking]) {
			problems = append(problems, "revoking "+revoking+", which has no cleanup record or is still in use")
		}
	}
	return &problems
}

// writeAPIError answers as Doppler does when a request fails, with the JSON content
// type set before the status, so the CLI reads the message.
func writeAPIError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"messages": []string{message}, "success": false})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// cliRun is one run of the CLI in a child process.
type cliRun struct {
	stdout, stderr string
	code           int
}

// runCLI runs this test binary as the CLI with home as the home folder, so it never
// reads or writes the real ~/.doppler, and with no DOPPLER_ variable from this shell.
func runCLI(t *testing.T, home string, args ...string) cliRun {
	t.Helper()
	return runCLIIn(t, home, home, nil, args...)
}

func runCLIIn(t *testing.T, home, dir string, env []string, args ...string) cliRun {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	all := append([]string{"--config-dir", filepath.Join(home, ".doppler"), "--no-check-version"}, args...)
	child := exec.Command(self, all...)
	child.Dir = dir
	child.Env = append(slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "DOPPLER_")
	}), append([]string{runCLIEnv + "=1", "HOME=" + home}, env...)...)
	var stdout, stderr bytes.Buffer
	child.Stdout, child.Stderr = &stdout, &stderr
	for _, f := range liveFakes {
		f.settle()
	}
	err = child.Run()
	for _, f := range liveFakes {
		f.settle()
	}
	run := cliRun{stdout: stdout.String(), stderr: stderr.String()}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		run.code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return run
}

// proxyRoot is where a CLI run with this home keeps the proxy's files.
func proxyRoot(home string) string { return filepath.Join(home, ".doppler", "proxy") }

func readState(t *testing.T, home string) *proxy.ProxyState {
	t.Helper()
	t.Setenv("HOME", home)
	state, err := proxy.LoadState()
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func addConfig(t *testing.T, home, apiURL, project, config string, extra ...string) cliRun {
	t.Helper()
	args := append([]string{"proxy", "configs", "add", "-p", project, "-c", config, "--token", "dp.ct.login", "--api-host", apiURL, "--json"}, extra...)
	return runCLI(t, home, args...)
}

func TestConfigsAddWritesTheConfigAndTheGlobalLink(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()

	run := addConfig(t, home, server.URL, "web", "dev")
	if run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	var printed proxyConfigView
	if err := json.Unmarshal([]byte(run.stdout), &printed); err != nil {
		t.Fatalf("configs add printed %q: %v", run.stdout, err)
	}
	if printed.ID != "cfg-web-dev" || printed.Label != "web/dev" || printed.WorkplaceSlug != "wp-1" || printed.WorkplaceName != "Acme" ||
		printed.TokenSlug != "tok-cfg-web-dev" || printed.Unbound != "deny" || len(printed.Links) != 1 || !printed.Links[0].Global {
		t.Fatalf("configs add printed %+v", printed)
	}

	state := readState(t, home)
	if len(state.Configs) != 1 || state.Configs[0].ID != "cfg-web-dev" {
		t.Fatalf("state configs = %+v", state.Configs)
	}
	global, ok := state.FindLink(state.GlobalLink)
	if !ok || global.Config != "cfg-web-dev" || global.Dir != "" || printed.Links[0].ID != global.ID {
		t.Fatalf("global link = %+v, %v", global, ok)
	}
	token, err := os.ReadFile(proxy.ConfigTokenPath("cfg-web-dev"))
	if err != nil || strings.TrimSpace(string(token)) != "dp.st.dev.svca" {
		t.Fatalf("token file = %q, %v", token, err)
	}
	policy, err := os.ReadFile(proxy.ConfigPolicyPath("cfg-web-dev"))
	if err != nil || !strings.Contains(string(policy), "unbound: deny") || !strings.Contains(string(policy), "GITHUB_TOKEN") {
		t.Fatalf("policy file = %q, %v", policy, err)
	}
	if len(api.tokenRequests) != 1 || api.tokenRequests[0]["access"] != "read" ||
		!strings.HasPrefix(api.tokenRequests[0]["name"].(string), "agent-proxy web/dev (") {
		t.Fatalf("token requests = %v", api.tokenRequests)
	}
	for _, secret := range []string{"dp.st.", global.Token} {
		if strings.Contains(run.stdout+run.stderr, secret) {
			t.Errorf("configs add output contains %q", secret)
		}
	}
	for _, path := range []string{proxy.StatePath(), proxy.ConfigTokenPath("cfg-web-dev"), proxy.ConfigPolicyPath("cfg-web-dev")} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", path, info, err)
		}
	}
}

func TestConfigsAddTakesUnboundFromTheStateOrTheFlag(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	api.add("web", "prd", "cfg-web-prd", map[string]string{})
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := proxy.WriteFileAtomic(proxy.StatePath(), []byte("version: 1\ndefault_unbound: trust-first-use\n")); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		config string
		flags  []string
		want   string
	}{
		{"dev", nil, "unbound: trust-first-use"},
		{"prd", []string{"--unbound", "deny"}, "unbound: deny"},
	} {
		if run := addConfig(t, home, server.URL, "web", tc.config, tc.flags...); run.code != 0 {
			t.Fatalf("configs add %s exited %d: %s", tc.config, run.code, run.stderr)
		}
		policy, err := os.ReadFile(proxy.ConfigPolicyPath("cfg-web-" + tc.config))
		if err != nil || !strings.Contains(string(policy), tc.want) {
			t.Errorf("web/%s policy = %q, want %q", tc.config, policy, tc.want)
		}
	}
}

func TestConfigsAddForAnAddedConfigChangesNothing(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("first configs add exited %d: %s", run.code, run.stderr)
	}
	before, err := os.ReadFile(filepath.Join(proxyRoot(home), "proxy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	run := addConfig(t, home, server.URL, "web", "dev")
	if run.code == 0 || !strings.Contains(run.stderr, "already added") {
		t.Fatalf("second configs add exited %d: %s", run.code, run.stderr)
	}
	after, _ := os.ReadFile(filepath.Join(proxyRoot(home), "proxy.yaml"))
	if !bytes.Equal(before, after) {
		t.Fatalf("proxy.yaml changed:\n%s\n---\n%s", before, after)
	}
	if len(api.tokenRequests) != 1 {
		t.Fatalf("%d service tokens were created", len(api.tokenRequests))
	}
}

func TestConfigsListPrintsEveryConfigWithItsLinks(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	api.add("api", "stg", "cfg-api-stg", map[string]string{})
	home := t.TempDir()
	for _, pc := range [][2]string{{"web", "dev"}, {"api", "stg"}} {
		if run := addConfig(t, home, server.URL, pc[0], pc[1]); run.code != 0 {
			t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
		}
	}
	run := runCLI(t, home, "proxy", "configs", "list", "--json")
	if run.code != 0 {
		t.Fatalf("configs list exited %d: %s", run.code, run.stderr)
	}
	var views []map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &views); err != nil {
		t.Fatal(err)
	}
	if len(views) != 2 || views[0]["label"] != "web/dev" || views[1]["label"] != "api/stg" {
		t.Fatalf("configs list = %v", views)
	}
	for _, key := range []string{"id", "project", "config", "label", "workplace_slug", "workplace_name", "token_slug", "token_name", "token_expires_at", "added_at", "policy_path", "unbound", "links"} {
		if _, ok := views[0][key]; !ok {
			t.Errorf("configs list has no %q", key)
		}
	}
	if links := views[0]["links"].([]any); len(links) != 1 || links[0].(map[string]any)["global"] != true {
		t.Errorf("web/dev links = %v", links)
	}
	if links := views[1]["links"].([]any); len(links) != 0 {
		t.Errorf("api/stg links = %v", links)
	}
	if strings.Contains(run.stdout, "dp.st.") || strings.Contains(run.stdout, "token\":") {
		t.Errorf("configs list printed a token: %s", run.stdout)
	}
}

func TestConfigsAddRevokesTheTokenWhenItCannotFinish(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{})
	home := t.TempDir()
	t.Setenv("HOME", home)
	// A file where the config's folder goes stops the token file from being written.
	if err := proxy.WriteFileAtomic(proxy.ConfigDir("cfg-web-dev"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	run := addConfig(t, home, server.URL, "web", "dev")
	if run.code == 0 {
		t.Fatalf("configs add succeeded: %s", run.stdout)
	}
	if len(api.tokenRequests) != 1 || len(api.revoked) != 1 || api.revoked[0] != "tok-cfg-web-dev" {
		t.Fatalf("created %d tokens and revoked %v", len(api.tokenRequests), api.revoked)
	}
	if data, _ := os.ReadFile(proxy.ConfigDir("cfg-web-dev")); string(data) != "x" {
		t.Fatal("configs add removed a file it did not make")
	}
	if state := readState(t, home); len(state.Configs) != 0 || len(state.Cleanup) != 0 {
		t.Fatalf("state after the failed add: %+v", state)
	}
	if _, err := os.Stat(proxy.CleanupTokenPath("tok-cfg-web-dev")); !os.IsNotExist(err) {
		t.Fatalf("the revoked token is still kept: %v", err)
	}
}

// A config ID or token slug from Doppler that would name a path outside its folder is
// refused before anything is written there.
func TestConfigsAddRefusesASlugThatIsNotAName(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "../x", map[string]string{})
	api.add("web", "prd", "cfg-web-prd", map[string]string{}).tokenSlug = "../x"
	home := t.TempDir()
	t.Setenv("HOME", home)
	// configs/../x and cleanup/../x are both proxy/x. A folder there holds a file of the
	// user's, which a write through either slug would overwrite or add to.
	outside := filepath.Join(proxy.Root(), "x")
	if err := proxy.WriteFileAtomic(filepath.Join(outside, "token"), []byte("mine")); err != nil {
		t.Fatal(err)
	}
	// The lock file a command takes is left out.
	proxyFiles := func() map[string]string {
		files := filesUnder(t, proxy.Root())
		delete(files, filepath.Join(proxy.Root(), "proxy.yaml.lock"))
		return files
	}
	before := proxyFiles()

	// --json prints the error as JSON, so its quotes are escaped.
	run := addConfig(t, home, server.URL, "web", "dev")
	if want := `Doppler returned the ID \"../x\" for web/dev, which is not a valid config ID`; run.code != 1 || !strings.Contains(run.stderr, want) {
		t.Fatalf("configs add with a config ID of ../x: exit %d, stderr %q, want %q", run.code, run.stderr, want)
	}
	api.settle()
	if len(api.tokenRequests) != 0 {
		t.Fatalf("configs add with a config ID of ../x minted %d tokens", len(api.tokenRequests))
	}
	if after := proxyFiles(); !maps.Equal(after, before) {
		t.Errorf("configs add with a config ID of ../x changed the proxy's files:\nbefore %v\nafter  %v", before, after)
	}

	// The token is moved aside and the file put back, so a token copy written to the
	// cleanup slug and then removed is seen.
	if err := os.RemoveAll(outside); err != nil {
		t.Fatal(err)
	}
	if err := proxy.WriteFileAtomic(outside, []byte("mine")); err != nil {
		t.Fatal(err)
	}
	before = proxyFiles()
	run = addConfig(t, home, server.URL, "web", "prd")
	if want := `Doppler returned the slug \"../x\" for the service token, which is not a valid token slug`; run.code != 1 || !strings.Contains(run.stderr, want) {
		t.Fatalf("configs add with a token slug of ../x: exit %d, stderr %q, want %q", run.code, run.stderr, want)
	}
	api.settle()
	if !slices.Equal(api.revoked, []string{"../x"}) {
		t.Errorf("revoked %v, want the token minted with the slug ../x", api.revoked)
	}
	if after := proxyFiles(); !maps.Equal(after, before) {
		t.Errorf("configs add with a token slug of ../x changed the proxy's files:\nbefore %v\nafter  %v", before, after)
	}
	if state := readState(t, home); len(state.Configs) != 0 || len(state.Cleanup) != 0 {
		t.Fatalf("state after the refused adds: %+v", state)
	}
}

// A token minted for a config is kept by a cleanup record until the save that adds the
// config, so a crash before that save leaves it to revoke, and a revoke that fails
// keeps it for the next command with the login.
func TestConfigsAddKeepsATokenItCouldNotRevoke(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	home := t.TempDir()
	t.Setenv("HOME", home)
	problems := auditTokens(api)
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if *problems != nil {
		t.Fatalf("configs add left a token untracked: %v", *problems)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 {
		t.Fatalf("cleanup after the add = %+v", state.Cleanup)
	}

	api.add("web", "prd", "cfg-web-prd", map[string]string{})
	if err := proxy.WriteFileAtomic(proxy.ConfigDir("cfg-web-prd"), []byte("x")); err != nil {
		t.Fatal(err)
	}
	api.setFailRevoke(true)
	run := addConfig(t, home, server.URL, "web", "prd")
	if run.code == 0 || !strings.Contains(run.stderr, "It is kept to try again") {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	if len(state.Configs) != 1 || len(state.Cleanup) != 1 || state.Cleanup[0].TokenSlug != "tok-cfg-web-prd" || state.Cleanup[0].ConfigID != "cfg-web-prd" {
		t.Fatalf("state after the failed add: %+v", state)
	}
	if token, err := os.ReadFile(proxy.CleanupTokenPath("tok-cfg-web-prd")); err != nil || !strings.HasPrefix(string(token), "dp.st.prd.") {
		t.Fatalf("the token kept for the revoke: %q, %v", token, err)
	}

	api.setFailRevoke(false)
	if err := os.Remove(proxy.ConfigDir("cfg-web-prd")); err != nil {
		t.Fatal(err)
	}
	if run := addConfig(t, home, server.URL, "web", "prd"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if !slices.Contains(api.revoked, "tok-cfg-web-prd") {
		t.Fatalf("the next command with the login revoked %v", api.revoked)
	}
	state = readState(t, home)
	if entry, ok := state.FindConfig("cfg-web-prd"); !ok || entry.TokenSlug != "tok-cfg-web-prd-2" || len(state.Cleanup) != 0 {
		t.Fatalf("state after the retry: %+v", state)
	}
	if _, err := os.Stat(proxy.CleanupTokenPath("tok-cfg-web-prd")); !os.IsNotExist(err) {
		t.Fatalf("the revoked token is still kept: %v", err)
	}
	if *problems != nil {
		t.Fatalf("a token was left untracked: %v", *problems)
	}
}

func TestConfigsNamesReadsWithTheConfigsServiceToken(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real", "AWS_KEY": "x"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	// No login: the names come with the config's service token alone.
	run := runCLI(t, home, "proxy", "configs", "names", "web/dev", "--json", "--api-host", server.URL)
	if run.code != 0 {
		t.Fatalf("configs names exited %d: %s", run.code, run.stderr)
	}
	var names []string
	if err := json.Unmarshal([]byte(run.stdout), &names); err != nil || strings.Join(names, ",") != "AWS_KEY,GITHUB_TOKEN" {
		t.Fatalf("configs names printed %q: %v", run.stdout, err)
	}
	if last := api.secretRequests[len(api.secretRequests)-1]; !strings.HasSuffix(last, " dp.st.dev.svca") {
		t.Fatalf("configs names read with %q", last)
	}
	if strings.Contains(run.stdout, "ghp_real") {
		t.Fatal("configs names printed a value")
	}
}
