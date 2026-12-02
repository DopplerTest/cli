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

	"github.com/DopplerHQ/cli/pkg/proxy"
)

// twoAddedConfigs adds web/dev, which gets the global link, and web/prd.
func twoAddedConfigs(t *testing.T) (*fakeDoppler, string, string) {
	t.Helper()
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd"})
	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, server.URL, "web", config); run.code != 0 {
			t.Fatalf("configs add web/%s exited %d: %s", config, run.code, run.stderr)
		}
	}
	t.Setenv("HOME", home)
	return api, server.URL, home
}

func removeConfig(t *testing.T, home, apiURL string, args ...string) cliRun {
	t.Helper()
	return runCLI(t, home, append([]string{"proxy", "configs", "remove", "--token", "dp.ct.login", "--api-host", apiURL, "--json"}, args...)...)
}

func TestConfigsRemoveRemovesTheConfigAndRevokesItsToken(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	run := removeConfig(t, home, apiURL, "web/prd")
	if run.code != 0 {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	var printed map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &printed); err != nil || printed["id"] != "cfg-web-prd" || printed["token_revoked"] != true {
		t.Fatalf("configs remove printed %q: %v", run.stdout, err)
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-web-prd" || len(api.revokedByToken) != 0 {
		t.Fatalf("revoked by slug %v, by token %v", api.revoked, api.revokedByToken)
	}
	state := readState(t, home)
	if _, ok := state.FindConfig("cfg-web-prd"); ok || len(state.Cleanup) != 0 {
		t.Fatalf("state after remove: %+v", state)
	}
	if _, err := os.Stat(proxy.ConfigDir("cfg-web-prd")); !os.IsNotExist(err) {
		t.Fatalf("the config's folder is still there: %v", err)
	}
}

func TestConfigsRemoveOfTheServedConfigNeedsUseFirst(t *testing.T) {
	_, apiURL, home := twoAddedConfigs(t)
	run := removeConfig(t, home, apiURL, "web/dev")
	if run.code == 0 || !strings.Contains(run.stderr, "the global link uses web/dev") || !strings.Contains(run.stderr, "then remove it") {
		t.Fatalf("configs remove of the served config exited %d: %s", run.code, run.stderr)
	}
	if run := removeConfig(t, home, apiURL, "web/prd"); run.code != 0 {
		t.Fatalf("configs remove web/prd exited %d: %s", run.code, run.stderr)
	}
	before := readState(t, home)
	link := before.Links[0]
	if run := removeConfig(t, home, apiURL, "web/dev"); run.code != 0 {
		t.Fatalf("configs remove of the last config exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	if len(state.Configs) != 0 || len(state.Links) != 0 || state.GlobalLink != "" {
		t.Fatalf("state after removing the last config: %+v", state)
	}
	if _, err := os.Stat(proxy.LinkDir(link.ID)); !os.IsNotExist(err) {
		t.Fatalf("the link's folder is still there: %v", err)
	}
}

func TestConfigsRemoveKeepsATokenItCouldNotRevokeAndRetriesIt(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	api.setFailRevoke(true)
	run := removeConfig(t, home, apiURL, "web/prd")
	if run.code != 0 || !strings.Contains(run.stderr, "could not be revoked") {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	if len(state.Cleanup) != 1 || state.Cleanup[0].TokenSlug != "tok-cfg-web-prd" {
		t.Fatalf("cleanup = %+v", state.Cleanup)
	}
	if token, err := os.ReadFile(proxy.CleanupTokenPath("tok-cfg-web-prd")); err != nil || !strings.HasPrefix(string(token), "dp.st.") {
		t.Fatalf("the token kept for the revoke: %q, %v", token, err)
	}

	api.setFailRevoke(false)
	api.add("api", "stg", "cfg-api-stg", map[string]string{})
	if run := addConfig(t, home, apiURL, "api", "stg"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-web-prd" {
		t.Fatalf("the next command with the login revoked %v", api.revoked)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 {
		t.Fatalf("cleanup after the retry = %+v", state.Cleanup)
	}
	if _, err := os.Stat(proxy.CleanupTokenPath("tok-cfg-web-prd")); !os.IsNotExist(err) {
		t.Fatalf("the kept token is still on disk: %v", err)
	}
}

func TestConfigsRemoveOfAnotherWorkplacesConfig(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	state := readState(t, home)
	prd, _ := state.FindConfig("cfg-web-prd")
	prd.WorkplaceSlug, prd.WorkplaceName = "wp-2", "Other"
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	token, _ := os.ReadFile(proxy.ConfigTokenPath("cfg-web-prd"))

	run := removeConfig(t, home, apiURL, "web/prd")
	if run.code != 0 || !strings.Contains(run.stderr, "--revoke-by-token") {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	if len(api.revoked) != 0 || len(api.revokedByToken) != 0 {
		t.Fatalf("a token of another workplace was revoked without --revoke-by-token: %v %v", api.revoked, api.revokedByToken)
	}
	if state := readState(t, home); len(state.Cleanup) != 1 || state.Cleanup[0].WorkplaceSlug != "wp-2" {
		t.Fatalf("cleanup = %+v", state.Cleanup)
	}

	// Another workplace's config, removed with --revoke-by-token.
	api.add("api", "stg", "cfg-api-stg", map[string]string{})
	if run := addConfig(t, home, apiURL, "api", "stg"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	state = readState(t, home)
	stg, _ := state.FindConfig("cfg-api-stg")
	stg.WorkplaceSlug = "wp-2"
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	stgToken, _ := os.ReadFile(proxy.ConfigTokenPath("cfg-api-stg"))
	if run := removeConfig(t, home, apiURL, "api/stg", "--revoke-by-token"); run.code != 0 {
		t.Fatalf("configs remove --revoke-by-token exited %d: %s", run.code, run.stderr)
	}
	// --revoke-by-token also revokes the web/prd token kept before.
	want := []string{strings.TrimSpace(string(token)), strings.TrimSpace(string(stgToken))}
	if strings.Join(api.revokedByToken, ",") != strings.Join(want, ",") {
		t.Fatalf("revoked by token %v, want %v", api.revokedByToken, want)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 {
		t.Fatalf("cleanup after --revoke-by-token = %+v", state.Cleanup)
	}
	if _, err := os.Stat(proxy.CleanupTokenPath("tok-cfg-web-prd")); !os.IsNotExist(err) {
		t.Fatalf("the kept token is still on disk: %v", err)
	}
}

func TestConfigsRotateReplacesTheTokenAndRevokesTheOld(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	before, _ := os.ReadFile(proxy.ConfigTokenPath("cfg-web-dev"))
	run := runCLI(t, home, "proxy", "configs", "rotate", "web/dev", "--token", "dp.ct.login", "--api-host", apiURL, "--json")
	if run.code != 0 {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	after, _ := os.ReadFile(proxy.ConfigTokenPath("cfg-web-dev"))
	if string(after) == string(before) || !strings.HasPrefix(string(after), "dp.st.") {
		t.Fatalf("token file before %q, after %q", before, after)
	}
	var printed map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &printed); err != nil || printed["token_slug"] != "tok-cfg-web-dev-2" {
		t.Fatalf("configs rotate printed %q: %v", run.stdout, err)
	}
	if strings.Contains(run.stdout, string(after)) || strings.Contains(run.stdout, "dp.st.") {
		t.Fatal("configs rotate printed a token")
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-web-dev" {
		t.Fatalf("revoked %v, want the old token", api.revoked)
	}
	if entry, _ := readState(t, home).FindConfig("cfg-web-dev"); entry.TokenSlug != "tok-cfg-web-dev-2" {
		t.Fatalf("state token slug = %q", entry.TokenSlug)
	}
}

func TestConfigsRotateRefusesAnotherWorkplacesConfig(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	state := readState(t, home)
	prd, _ := state.FindConfig("cfg-web-prd")
	prd.WorkplaceSlug, prd.WorkplaceName = "wp-2", "Other"
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	created := len(api.tokenRequests)
	run := runCLI(t, home, "proxy", "configs", "rotate", "web/prd", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code == 0 || !strings.Contains(run.stderr, "Log in to Other") {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	if len(api.tokenRequests) != created {
		t.Fatal("a token was created for a config of another workplace")
	}
}

func TestConfigsRotateKeepsAnOldTokenItCouldNotRevoke(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	api.setFailRevoke(true)
	run := runCLI(t, home, "proxy", "configs", "rotate", "web/dev", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code != 0 || !strings.Contains(run.stderr, "could not be revoked") {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	entry, _ := state.FindConfig("cfg-web-dev")
	if entry.TokenSlug != "tok-cfg-web-dev-2" || len(state.Cleanup) != 1 || state.Cleanup[0].TokenSlug != "tok-cfg-web-dev" {
		t.Fatalf("after rotate: token %q, cleanup %+v", entry.TokenSlug, state.Cleanup)
	}
}

// remove says which links went with the config: in removed_links with --json, where
// links stays empty as before, and one line each in the plain output.
func TestConfigsRemoveListsTheLinksItRemoves(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	dir := linkedDir(t, "site")
	dirLink := linkJSON(t, home, "proxy", "link", "web/prd", "--dir", dir)
	noDir := linkJSON(t, home, "proxy", "link", "web/prd", "--no-dir")
	run := removeConfig(t, home, apiURL, "web/prd")
	var printed proxyRemovedView
	if err := json.Unmarshal([]byte(run.stdout), &printed); err != nil || run.code != 0 {
		t.Fatalf("configs remove exited %d and printed %q: %v %s", run.code, run.stdout, err, run.stderr)
	}
	removed := printed.RemovedLinks
	if len(printed.Links) != 0 || len(removed) != 2 ||
		removed[0].ID != dirLink.ID || removed[0].Dir != dir || removed[0].Global ||
		removed[1].ID != noDir.ID || removed[1].Dir != "" || removed[1].CreatedAt == "" {
		t.Fatalf("configs remove printed links %+v and removed_links %+v", printed.Links, removed)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &raw); err != nil {
		t.Fatal(err)
	}
	if links, ok := raw["links"].([]any); !ok || len(links) != 0 {
		t.Fatalf("links = %#v, want an empty array", raw["links"])
	}

	dir = linkedDir(t, "app")
	api.add("web", "stg", "cfg-web-stg", map[string]string{})
	if run := addConfig(t, home, apiURL, "web", "stg"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	dirLink = linkJSON(t, home, "proxy", "link", "web/stg", "--dir", dir)
	noDir = linkJSON(t, home, "proxy", "link", "web/stg", "--no-dir")
	run = runCLI(t, home, "proxy", "configs", "remove", "--token", "dp.ct.login", "--api-host", apiURL, "web/stg")
	if run.code != 0 || !strings.Contains(run.stdout, "Removed link "+dirLink.ID+" ("+dir+")") || !strings.Contains(run.stdout, "Removed link "+noDir.ID+" (no directory)") {
		t.Fatalf("configs remove exited %d and printed %q: %s", run.code, run.stdout, run.stderr)
	}

	global := readState(t, home).GlobalLink
	run = runCLI(t, home, "proxy", "configs", "remove", "--token", "dp.ct.login", "--api-host", apiURL, "web/dev")
	if run.code != 0 || !strings.Contains(run.stdout, "Removed web/dev (cfg-web-dev)") || !strings.Contains(run.stdout, "Removed link "+global+" (the global link)") {
		t.Fatalf("configs remove of the last config exited %d and printed %q: %s", run.code, run.stdout, run.stderr)
	}
}

func TestConfigsRemoveWithNoLinkListsNone(t *testing.T) {
	_, apiURL, home := twoAddedConfigs(t)
	run := removeConfig(t, home, apiURL, "web/prd")
	var raw map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &raw); err != nil || run.code != 0 {
		t.Fatalf("configs remove exited %d and printed %q: %v", run.code, run.stdout, err)
	}
	if links, ok := raw["removed_links"].([]any); !ok || len(links) != 0 {
		t.Fatalf("removed_links = %#v, want an empty array", raw["removed_links"])
	}
}
