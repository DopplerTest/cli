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
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DopplerHQ/cli/pkg/http"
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
	problems := auditTokens(api)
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
	if *problems != nil {
		t.Fatalf("a token was left untracked: %v", *problems)
	}
}

// remove saves the config's removal with a cleanup record of its token before it
// revokes the token, so the revoke never runs while the state still serves the token.
func TestConfigsRemoveKeepsTheTokenBeforeItRevokesIt(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	problems := auditTokens(api)
	if run := removeConfig(t, home, apiURL, "web/prd"); run.code != 0 {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-web-prd" || *problems != nil {
		t.Fatalf("revoked %v with %v", api.revoked, *problems)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 {
		t.Fatalf("cleanup after the revoke = %+v", state.Cleanup)
	}
	if _, err := os.Stat(proxy.CleanupTokenPath("tok-cfg-web-prd")); !os.IsNotExist(err) {
		t.Fatalf("the revoked token is still kept: %v", err)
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
	problems := auditTokens(api)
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
	if err := json.Unmarshal([]byte(run.stdout), &printed); err != nil || printed["token_slug"] != "tok-cfg-web-dev-2" || printed["token_revoked"] != true {
		t.Fatalf("configs rotate printed %q: %v", run.stdout, err)
	}
	if strings.Contains(run.stdout, string(after)) || strings.Contains(run.stdout, "dp.st.") {
		t.Fatal("configs rotate printed a token")
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-web-dev" {
		t.Fatalf("revoked %v, want the old token", api.revoked)
	}
	state := readState(t, home)
	if entry, _ := state.FindConfig("cfg-web-dev"); entry.TokenSlug != "tok-cfg-web-dev-2" || len(state.Cleanup) != 0 {
		t.Fatalf("state token slug = %q, cleanup %+v", entry.TokenSlug, state.Cleanup)
	}
	if entries, _ := os.ReadDir(filepath.Join(proxyRoot(home), "cleanup")); len(entries) != 0 {
		t.Fatalf("token files kept after the rotate: %v", entries)
	}
	if *problems != nil {
		t.Fatalf("a token was left untracked: %v", *problems)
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
	problems := auditTokens(api)
	api.setFailRevoke(true)
	run := runCLI(t, home, "proxy", "configs", "rotate", "web/dev", "--token", "dp.ct.login", "--api-host", apiURL, "--json")
	if run.code != 0 || !strings.Contains(run.stderr, "could not be revoked") {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	var printed map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &printed); err != nil || printed["token_slug"] != "tok-cfg-web-dev-2" || printed["token_revoked"] != false {
		t.Fatalf("configs rotate printed %q: %v", run.stdout, err)
	}
	state := readState(t, home)
	entry, _ := state.FindConfig("cfg-web-dev")
	if entry.TokenSlug != "tok-cfg-web-dev-2" || len(state.Cleanup) != 1 || state.Cleanup[0].TokenSlug != "tok-cfg-web-dev" {
		t.Fatalf("after rotate: token %q, cleanup %+v", entry.TokenSlug, state.Cleanup)
	}
	if token, err := os.ReadFile(state.Cleanup[0].TokenFile); err != nil || !strings.HasPrefix(string(token), "dp.st.dev.") {
		t.Fatalf("the old token kept for the revoke: %q, %v", token, err)
	}

	api.setFailRevoke(false)
	if run := removeConfig(t, home, apiURL, "web/prd"); run.code != 0 {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-web-dev,tok-cfg-web-prd" {
		t.Fatalf("revoked %v, want the old token retried first", api.revoked)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 {
		t.Fatalf("cleanup after the retry = %+v", state.Cleanup)
	}
	if *problems != nil {
		t.Fatalf("a token was left untracked: %v", *problems)
	}
}

// A rotate that stops after it writes the new token file and before it saves proxy.yaml
// leaves the config's file with the new token, proxy.yaml with the old token's slug, and
// a cleanup record of the new token. The retry leaves the token the file holds alone,
// and the next rotate of the config revokes both earlier tokens.
func TestConfigsRotateStoppedBeforeItsSaveKeepsTheConfigReading(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	newer, slug := mintFor(t, apiURL, "web", "dev")
	state := readState(t, home)
	rec := proxy.CleanupEntry{ConfigID: "cfg-web-dev", WorkplaceSlug: "wp-1", Project: "web", Config: "dev", TokenSlug: slug, TokenFile: proxy.CleanupTokenPath(slug)}
	for _, path := range []string{rec.TokenFile, proxy.ConfigTokenPath("cfg-web-dev")} {
		if err := proxy.WriteFileAtomic(path, []byte(newer+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	state.Cleanup = append(state.Cleanup, rec)
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	problems := auditTokens(api)

	if run := runCLI(t, home, "proxy", "configs", "names", "web/dev", "--api-host", apiURL); run.code != 0 {
		t.Fatalf("configs names exited %d: %s", run.code, run.stderr)
	}
	if run := removeConfig(t, home, apiURL, "web/prd"); run.code != 0 {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	if slices.Contains(api.revoked, slug) {
		t.Fatalf("the retry revoked the token the config's file holds: %v", api.revoked)
	}

	run := runCLI(t, home, "proxy", "configs", "rotate", "web/dev", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code != 0 || strings.Contains(run.stderr, "could not be revoked") {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	if run := runCLI(t, home, "proxy", "configs", "names", "web/dev", "--api-host", apiURL); run.code != 0 {
		t.Fatalf("configs names after the rotate exited %d: %s", run.code, run.stderr)
	}
	if run := addConfig(t, home, apiURL, "web", "prd"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if !slices.Contains(api.revoked, "tok-cfg-web-dev") || !slices.Contains(api.revoked, slug) {
		t.Fatalf("revoked %v, want both earlier tokens of web/dev", api.revoked)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 || *problems != nil {
		t.Fatalf("cleanup %+v with %v", state.Cleanup, *problems)
	}
}

// mintFor creates a service token for project/config through the fake API, as a
// command that stopped part way would have.
func mintFor(t *testing.T, apiURL, project, config string) (token, slug string) {
	t.Helper()
	created, apiErr := http.CreateConfigServiceToken(apiURL, true, "dp.ct.login", project, config, "agent-proxy "+project+"/"+config+" (host)", time.Time{}, "read")
	if !apiErr.IsNil() {
		t.Fatal(apiErr.Unwrap())
	}
	return created.Token, created.Slug
}

// A record of a config that is still added, whose token copy cannot be read, may be the
// token the config reads with, so the retry keeps it and does not revoke it.
func TestConfigsRetryKeepsARecordItCannotCheck(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	_, slug := mintFor(t, apiURL, "web", "dev")
	state := readState(t, home)
	state.Cleanup = []proxy.CleanupEntry{{ConfigID: "cfg-web-dev", WorkplaceSlug: "wp-1", Project: "web", Config: "dev", TokenSlug: slug, TokenFile: proxy.CleanupTokenPath(slug)}}
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	if run := removeConfig(t, home, apiURL, "web/prd"); run.code != 0 {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	if slices.Contains(api.revoked, slug) {
		t.Fatalf("revoked %v, which may be in use", api.revoked)
	}
	if state := readState(t, home); len(state.Cleanup) != 1 || state.Cleanup[0].TokenSlug != slug {
		t.Fatalf("cleanup = %+v", state.Cleanup)
	}
}

// After an interrupted rotate, the config's file holds a newer token than the one
// proxy.yaml names. remove keeps each token under its own slug, so --revoke-by-token
// never revokes one token and drops the record of the other.
func TestConfigsRemoveAfterAnInterruptedRotateKeepsEachToken(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	state := readState(t, home)
	prd, _ := state.FindConfig("cfg-web-prd")
	prd.WorkplaceSlug, prd.WorkplaceName = "wp-2", "Other"
	newer, slug := mintFor(t, apiURL, "web", "prd")
	rec := proxy.CleanupEntry{ConfigID: "cfg-web-prd", WorkplaceSlug: "wp-2", Project: "web", Config: "prd", TokenSlug: slug, TokenFile: proxy.CleanupTokenPath(slug)}
	for _, path := range []string{rec.TokenFile, proxy.ConfigTokenPath("cfg-web-prd")} {
		if err := proxy.WriteFileAtomic(path, []byte(newer+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	state.Cleanup = append(state.Cleanup, rec)
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}

	if run := removeConfig(t, home, apiURL, "web/prd", "--revoke-by-token"); run.code != 0 {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	if strings.Join(api.revokedByToken, ",") != newer {
		t.Fatalf("revoked by token %v, want only the newer token", api.revokedByToken)
	}
	state = readState(t, home)
	if len(state.Cleanup) != 1 || state.Cleanup[0].TokenSlug != "tok-cfg-web-prd" || state.Cleanup[0].TokenFile != "" {
		t.Fatalf("cleanup = %+v, want the record of the token proxy.yaml named, with no copy", state.Cleanup)
	}
}

// A token copy that no record keeps, as a command that stopped before it saved or
// dropped the record leaves, is removed by the next retry.
func TestConfigsRetryRemovesATokenCopyNoRecordKeeps(t *testing.T) {
	_, apiURL, home := twoAddedConfigs(t)
	stray := proxy.CleanupTokenPath("tok-stray")
	if err := proxy.WriteFileAtomic(stray, []byte("dp.st.stray\n")); err != nil {
		t.Fatal(err)
	}
	if run := removeConfig(t, home, apiURL, "web/prd"); run.code != 0 {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	if _, err := os.Stat(stray); !os.IsNotExist(err) {
		t.Fatalf("the stray token copy is still there: %v", err)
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

// After a rename in Doppler, remove deletes the token under the config's new names,
// which the token itself reads, and not under the stored names.
func TestConfigsRemoveAfterARenameRevokesTheToken(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	api.rename("web/prd", "web/production")
	run := removeConfig(t, home, apiURL, "cfg-web-prd")
	if run.code != 0 || strings.Contains(run.stderr, "could not be revoked") {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-web-prd" {
		t.Fatalf("revoked %v", api.revoked)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 {
		t.Fatalf("cleanup = %+v", state.Cleanup)
	}
}

// Config web/prd is renamed and another config takes its old name. rotate reads the
// config's names with its own token, so it mints for the renamed config, and revokes
// the old token under the new names.
func TestConfigsRotateAfterARenameMintsForTheSameConfig(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	problems := auditTokens(api)
	api.rename("web/prd", "web/production")
	api.add("web", "prd", "cfg-other", map[string]string{"GITHUB_TOKEN": "ghp_other"})
	run := runCLI(t, home, "proxy", "configs", "rotate", "cfg-web-prd", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code != 0 || strings.Contains(run.stderr, "could not be revoked") {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	last := api.tokenRequests[len(api.tokenRequests)-1]
	if last["name"] == nil || !strings.Contains(last["name"].(string), "web/production") {
		t.Fatalf("minted %v", last)
	}
	state := readState(t, home)
	if entry, _ := state.FindConfig("cfg-web-prd"); entry.TokenSlug != "tok-cfg-web-prd-2" || len(state.Cleanup) != 0 {
		t.Fatalf("after rotate: %+v", state)
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-web-prd" || *problems != nil {
		t.Fatalf("revoked %v with %v", api.revoked, *problems)
	}
}

// When the config's own token cannot read its names, rotate mints under the stored
// names. After a rename that is another config, so rotate checks the new token's
// config, stops and revokes it, and leaves the config as it was.
func TestConfigsRotateRefusesATokenForAnotherConfig(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	problems := auditTokens(api)
	api.rename("web/prd", "web/production")
	api.add("web", "prd", "cfg-other", map[string]string{"GITHUB_TOKEN": "ghp_other"})
	if err := proxy.WriteFileAtomic(proxy.ConfigTokenPath("cfg-web-prd"), []byte("dp.st.unreadable\n")); err != nil {
		t.Fatal(err)
	}
	before := readState(t, home)
	run := runCLI(t, home, "proxy", "configs", "rotate", "cfg-web-prd", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code == 0 || !strings.Contains(run.stderr, "reads web/prd (cfg-other) and not web/prd (cfg-web-prd)") {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	if strings.Join(api.revoked, ",") != "tok-cfg-other" || *problems != nil {
		t.Fatalf("revoked %v with %v", api.revoked, *problems)
	}
	state := readState(t, home)
	entry, _ := state.FindConfig("cfg-web-prd")
	if was, _ := before.FindConfig("cfg-web-prd"); entry.TokenSlug != was.TokenSlug || len(state.Cleanup) != 0 {
		t.Fatalf("after the refused rotate: %+v", state)
	}
	if token, _ := os.ReadFile(proxy.ConfigTokenPath("cfg-web-prd")); string(token) != "dp.st.unreadable\n" {
		t.Fatalf("token file = %q", token)
	}
}

// A refused token whose revoke fails is kept under the config it reads, so the retry
// revokes it there.
func TestConfigsRotateKeepsARefusedTokenUnderItsOwnConfig(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	problems := auditTokens(api)
	api.rename("web/prd", "web/production")
	api.add("web", "prd", "cfg-other", map[string]string{})
	if err := proxy.WriteFileAtomic(proxy.ConfigTokenPath("cfg-web-prd"), []byte("dp.st.unreadable\n")); err != nil {
		t.Fatal(err)
	}
	api.setFailRevoke(true)
	run := runCLI(t, home, "proxy", "configs", "rotate", "cfg-web-prd", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code == 0 || !strings.Contains(run.stderr, "It is kept to try again") {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	if len(state.Cleanup) != 1 || state.Cleanup[0].ConfigID != "cfg-other" || state.Cleanup[0].Config != "prd" || state.Cleanup[0].TokenSlug != "tok-cfg-other" {
		t.Fatalf("cleanup = %+v", state.Cleanup)
	}

	api.setFailRevoke(false)
	api.add("api", "stg", "cfg-api-stg", map[string]string{})
	if run := addConfig(t, home, apiURL, "api", "stg"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if !slices.Contains(api.revoked, "tok-cfg-other") || len(readState(t, home).Cleanup) != 0 || *problems != nil {
		t.Fatalf("revoked %v with %v", api.revoked, *problems)
	}
}

// A record whose token is already revoked, as when the save that drops a record fails
// after its revoke, is dropped at the next retry. The same answer under names that now
// belong to another config does not drop it, since its token may still be live.
func TestConfigsRetryDropsTheRecordOfATokenThatIsGone(t *testing.T) {
	_, apiURL, home := twoAddedConfigs(t)
	if run := removeConfig(t, home, apiURL, "web/prd"); run.code != 0 {
		t.Fatalf("configs remove exited %d: %s", run.code, run.stderr)
	}
	state := readState(t, home)
	state.Cleanup = []proxy.CleanupEntry{{ConfigID: "cfg-web-prd", WorkplaceSlug: "wp-1", Project: "web", Config: "prd", TokenSlug: "tok-cfg-web-prd"}}
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	run := runCLI(t, home, "proxy", "configs", "rotate", "web/dev", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code != 0 {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 {
		t.Fatalf("cleanup after the retry = %+v", state.Cleanup)
	}
}

func TestConfigsRetryKeepsARecordWhoseNamesAreAnotherConfigs(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	// web/prd's token is live and kept only by a record with no token file, so its
	// names cannot be read again after the rename.
	state := readState(t, home)
	state.Configs = slices.DeleteFunc(state.Configs, func(c proxy.ConfigEntry) bool { return c.ID == "cfg-web-prd" })
	state.Cleanup = []proxy.CleanupEntry{{ConfigID: "cfg-web-prd", WorkplaceSlug: "wp-1", Project: "web", Config: "prd", TokenSlug: "tok-cfg-web-prd"}}
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	api.rename("web/prd", "web/production")
	api.add("web", "prd", "cfg-other", map[string]string{})
	run := runCLI(t, home, "proxy", "configs", "rotate", "web/dev", "--token", "dp.ct.login", "--api-host", apiURL)
	if run.code != 0 {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	if slices.Contains(api.revoked, "tok-cfg-web-prd") {
		t.Fatal("the token was revoked under another config's names")
	}
	if state := readState(t, home); len(state.Cleanup) != 1 || state.Cleanup[0].TokenSlug != "tok-cfg-web-prd" {
		t.Fatalf("cleanup = %+v", state.Cleanup)
	}
}

// A record keeps a copy of its token. Once Doppler no longer accepts that token the
// record is dropped, even when its stored names now lead to another config, where a
// slug delete can never succeed.
func TestConfigsRetryDropsARecordWhoseTokenIsRefused(t *testing.T) {
	api, apiURL, home := twoAddedConfigs(t)
	token, slug := mintFor(t, apiURL, "web", "prd")
	if apiErr := http.DeleteConfigServiceToken(apiURL, true, "dp.ct.login", "web", "prd", slug, ""); !apiErr.IsNil() {
		t.Fatal(apiErr.Unwrap())
	}
	api.rename("web/prd", "web/production")
	api.add("web", "prd", "cfg-other", map[string]string{})
	state := readState(t, home)
	rec := proxy.CleanupEntry{ConfigID: "cfg-web-prd", WorkplaceSlug: "wp-1", Project: "web", Config: "prd", TokenSlug: slug, TokenFile: proxy.CleanupTokenPath(slug)}
	if err := proxy.WriteFileAtomic(rec.TokenFile, []byte(token+"\n")); err != nil {
		t.Fatal(err)
	}
	state.Cleanup = append(state.Cleanup, rec)
	if err := proxy.SaveState(state); err != nil {
		t.Fatal(err)
	}
	api.add("api", "stg", "cfg-api-stg", map[string]string{})
	if run := addConfig(t, home, apiURL, "api", "stg"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	if state := readState(t, home); len(state.Cleanup) != 0 {
		t.Fatalf("cleanup after the retry = %+v", state.Cleanup)
	}
	if _, err := os.Stat(rec.TokenFile); !os.IsNotExist(err) {
		t.Fatalf("the token copy is still there: %v", err)
	}
}
