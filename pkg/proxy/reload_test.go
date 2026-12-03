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

package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DopplerHQ/cli/pkg/models"
	agentproxy "github.com/DopplerTest/agent-proxy"
)

// twoConfigState saves a state with two configs, each with a policy file, and the
// global link on the first.
func twoConfigState(t *testing.T) *ProxyState {
	t.Helper()
	useTempHome(t)
	s := NewState()
	s.Passthrough = []string{"api.anthropic.com"}
	s.Configs = []ConfigEntry{testConfig("cfg-a", "web", "dev"), testConfig("cfg-b", "web", "prd")}
	link, err := s.NewLink("cfg-a", "", "now")
	if err != nil {
		t.Fatal(err)
	}
	s.Links = []LinkEntry{link}
	s.GlobalLink = link.ID
	for _, c := range s.Configs {
		if err := ScaffoldPolicyFile(ConfigPolicyPath(c.ID), "deny"); err != nil {
			t.Fatal(err)
		}
	}
	if err := SaveState(s); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBuildServesTheGlobalLinksConfig(t *testing.T) {
	s := twoConfigState(t)
	if err := WriteFileAtomic(ConfigPolicyPath("cfg-a"), []byte("bindings:\n  GH:\n    - host: api.github.com\npass_by_value: [MODEL_KEY]\n")); err != nil {
		t.Fatal(err)
	}
	b := &PolicyBuilder{ExtraPassthrough: []string{"claude.ai"}}
	p, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Links) != 1 || p.Links[0].ID != s.GlobalLink || p.Links[0].Token != s.Links[0].Token ||
		p.Links[0].ConfigID != "cfg-a" || p.Links[0].EnvPath != LinkEnvPath(s.GlobalLink) {
		t.Fatalf("links = %+v", p.Links)
	}
	if len(p.Configs) != 1 || p.Configs[0].ID != "cfg-a" || p.Configs[0].Label != "web/dev" || p.Configs[0].Secrets == nil {
		t.Fatalf("configs = %+v", p.Configs)
	}
	if ok, _ := p.Configs[0].Binding.Allowed(agentproxy.BindingRequest{Name: "GH", Dest: agentproxy.Destination{Host: "api.github.com"}}); !ok {
		t.Error("the policy file's binding is not in force")
	}
	if !slices.Equal(p.Configs[0].PassByValue, []string{"MODEL_KEY"}) {
		t.Errorf("pass by value = %v", p.Configs[0].PassByValue)
	}
	if !slices.Equal(p.PassthroughHosts, []string{"api.anthropic.com", "claude.ai"}) {
		t.Errorf("passthrough = %v", p.PassthroughHosts)
	}
	if info, err := os.Stat(LinkDir(s.GlobalLink)); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("link folder: %v, %v", info, err)
	}
}

// Every link is served, with every config a link uses, and a config no link uses is not.
func TestBuildServesEveryLinkAndTheConfigsTheyUse(t *testing.T) {
	s := twoConfigState(t)
	s.Configs = append(s.Configs, testConfig("cfg-c", "web", "stg"))
	dirLink, err := s.NewLink("cfg-b", "/work/site", "now")
	if err != nil {
		t.Fatal(err)
	}
	s.Links = append(s.Links, dirLink)
	if err := SaveState(s); err != nil {
		t.Fatal(err)
	}
	p, err := (&PolicyBuilder{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Links) != 2 || p.Links[0].ID != s.GlobalLink || p.Links[0].ConfigID != "cfg-a" ||
		p.Links[1].ID != dirLink.ID || p.Links[1].Token != dirLink.Token || p.Links[1].ConfigID != "cfg-b" || p.Links[1].EnvPath != LinkEnvPath(dirLink.ID) {
		t.Fatalf("links = %+v", p.Links)
	}
	if len(p.Configs) != 2 || p.Configs[0].ID != "cfg-a" || p.Configs[1].ID != "cfg-b" || p.Configs[1].Label != "web/prd" {
		t.Fatalf("configs = %+v, want cfg-a and cfg-b and not cfg-c, which no link uses", p.Configs)
	}
	files := ServedFiles()
	if !slices.Contains(files, ConfigPolicyPath("cfg-b")) || !slices.Contains(files, ConfigTokenPath("cfg-b")) || slices.Contains(files, ConfigPolicyPath("cfg-c")) {
		t.Fatalf("watched files = %v", files)
	}
}

func TestBuildWithNoLinksHasNoLinks(t *testing.T) {
	useTempHome(t)
	p, err := (&PolicyBuilder{}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Links) != 0 || len(p.Configs) != 0 {
		t.Fatalf("policy = %+v, want no links and no configs", p)
	}
}

func TestBuildKeepsTheLinkOfAConfigThatFailsToLoad(t *testing.T) {
	s := twoConfigState(t)
	if err := WriteFileAtomic(ConfigPolicyPath("cfg-a"), []byte("bindngs: {}\n")); err != nil {
		t.Fatal(err)
	}
	p, err := (&PolicyBuilder{}).Build()
	var fileErr *PolicyFileError
	if !errors.As(err, &fileErr) || fileErr.Config.ID != "cfg-a" {
		t.Fatalf("Build() error = %v, want a PolicyFileError for cfg-a", err)
	}
	if len(p.Configs) != 0 || len(p.Links) != 1 || p.Links[0].ID != s.GlobalLink {
		t.Fatalf("policy = %+v, want the link kept and no config", p)
	}
}

func TestBuildKeepsOneSourceForAConfig(t *testing.T) {
	twoConfigState(t)
	b := &PolicyBuilder{}
	first, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	second, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	if first.Configs[0].Secrets != second.Configs[0].Secrets {
		t.Fatal("a rebuild made a new source, which drops the config's snapshot")
	}
}

func TestFilesWatcherReportsEachChangeOnce(t *testing.T) {
	useTempHome(t)
	path := StatePath()
	if err := WriteFileAtomic(path, []byte("version: 1\n")); err != nil {
		t.Fatal(err)
	}
	w := NewFilesWatcher(func() []string { return []string{path} })
	check := func(step string, wantChanged bool, wantGone int) {
		t.Helper()
		changed, gone := w.Check()
		if changed != wantChanged || len(gone) != wantGone {
			t.Fatalf("%s: changed = %v, gone = %v", step, changed, gone)
		}
	}
	check("nothing saved", false, 0)
	if err := WriteFileAtomic(path, []byte("version: 1\nlisten_address: 127.0.0.1:1\n")); err != nil {
		t.Fatal(err)
	}
	check("a save", true, 0)
	check("the same contents", false, 0)
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("a blank file", false, 0)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check("a removed file", false, 1)
	check("still removed", false, 0)
}

// fakeReloader records each policy the proxy is given.
type fakeReloader struct {
	mu       sync.Mutex
	policies []agentproxy.Policy
}

func (f *fakeReloader) Reload(p agentproxy.Policy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policies = append(f.policies, p)
	return nil
}

func (f *fakeReloader) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.policies)
}

func (f *fakeReloader) last() agentproxy.Policy {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.policies[len(f.policies)-1]
}

// watchState reloads r on each change of the served files, and returns the policy it
// starts from.
func watchState(t *testing.T, r Reloader, logf func(string, ...any)) agentproxy.Policy {
	t.Helper()
	return watchWith(t, r, &PolicyBuilder{}, logf)
}

// watchWith is watchState with b building each policy.
func watchWith(t *testing.T, r Reloader, b *PolicyBuilder, logf func(string, ...any)) agentproxy.Policy {
	t.Helper()
	w := NewFilesWatcher(ServedFiles)
	initial, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go w.Watch(ctx, 5*time.Millisecond, ReloadOnChange(r, b, initial, logf), func(string) {})
	return initial
}

// eventRecorder is an event sink that keeps every event.
type eventRecorder struct {
	mu     sync.Mutex
	events []agentproxy.Event
}

func (r *eventRecorder) Emit(ev agentproxy.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

// of returns the events of type typ, in order.
func (r *eventRecorder) of(typ string) []agentproxy.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []agentproxy.Event
	for _, ev := range r.events {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSavingTheStateReloadsThePolicy(t *testing.T) {
	s := twoConfigState(t)
	r := &fakeReloader{}
	watchState(t, r, t.Logf)

	s.Links[0].Config = "cfg-b"
	if err := WithWriteLock(func() error { return SaveState(s) }); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a reload", func() bool { return r.count() > 0 })
	p := r.last()
	if len(p.Configs) != 1 || p.Configs[0].ID != "cfg-b" || p.Links[0].ID != s.GlobalLink || p.Links[0].ConfigID != "cfg-b" {
		t.Fatalf("reloaded policy = %+v", p)
	}
}

// A policy file that does not load leaves its config served as before, and the rest
// of the change still reaches the proxy. A refresh_failed event, which the app reads,
// says why.
func TestABadPolicyFileLeavesItsConfigAsItIsServed(t *testing.T) {
	s := twoConfigState(t)
	r := &fakeReloader{}
	events := &eventRecorder{}
	initial := watchWith(t, r, &PolicyBuilder{Events: events}, t.Logf)
	if err := WriteFileAtomic(ConfigPolicyPath("cfg-a"), []byte("bindings:\n  GH:\n    - host: api.github.com\n      path: [/x]\n")); err != nil {
		t.Fatal(err)
	}
	dirLink, err := s.NewLink("cfg-b", "/work/site", "now")
	if err != nil {
		t.Fatal(err)
	}
	s.Links = append(s.Links, dirLink)
	if err := WithWriteLock(func() error { return SaveState(s) }); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a reload with the new link", func() bool { return r.count() > 0 && len(r.last().Links) == 2 })
	p := r.last()
	a, ok := configSetOf(p, "cfg-a")
	if !ok || a.Binding != initial.Configs[0].Binding {
		t.Fatalf("cfg-a = %+v, want it served with the binding it had", p.Configs)
	}
	if _, ok := configSetOf(p, "cfg-b"); !ok {
		t.Fatalf("configs = %+v, want cfg-b, which the new link uses", p.Configs)
	}
	failed := events.of("refresh_failed")
	if len(failed) == 0 || failed[0].Config != "cfg-a" || failed[0].Label != "web/dev" ||
		!strings.Contains(failed[0].Reason, ConfigPolicyPath("cfg-a")) || !strings.Contains(failed[0].Reason, "served as before") {
		t.Fatalf("refresh_failed events = %+v, want one for cfg-a that names its policy file", failed)
	}
	if notAdded := events.of("config_not_added"); len(notAdded) != 0 {
		t.Fatalf("config_not_added events = %+v, want none for a config still served", notAdded)
	}
}

func TestBuildKeepsTheSourceThroughABadPolicyEdit(t *testing.T) {
	twoConfigState(t)
	b := &PolicyBuilder{}
	first, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(ConfigPolicyPath("cfg-a"))
	if err := WriteFileAtomic(ConfigPolicyPath("cfg-a"), []byte("bindngs: {}\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Build(); err == nil {
		t.Fatal("a bad policy file built")
	}
	if err := WriteFileAtomic(ConfigPolicyPath("cfg-a"), good); err != nil {
		t.Fatal(err)
	}
	fixed, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	if fixed.Configs[0].Secrets != first.Configs[0].Secrets {
		t.Fatal("fixing the policy file made a new source, which drops the config's snapshot")
	}
}

func TestBuildLogsTheIgnoredKeysOnce(t *testing.T) {
	twoConfigState(t)
	data, _ := os.ReadFile(ConfigPolicyPath("cfg-a"))
	if err := WriteFileAtomic(ConfigPolicyPath("cfg-a"), append(data, []byte("binding_sync: false\n")...)); err != nil {
		t.Fatal(err)
	}
	var lines int
	b := &PolicyBuilder{Logf: func(format string, _ ...any) {
		if strings.Contains(format, "is not read from") {
			lines++
		}
	}}
	for i := 0; i < 3; i++ {
		if _, err := b.Build(); err != nil {
			t.Fatal(err)
		}
	}
	if lines != 1 {
		t.Fatalf("the ignored key was logged %d times", lines)
	}
}

// A link moved to a config whose policy file does not load is served with no config,
// so it never keeps the values of the config it left. The config is reported with a
// config_not_added event, which the app reads, on each reload until the file loads.
func TestMovingTheLinkToAConfigThatDoesNotLoadServesNothing(t *testing.T) {
	s := twoConfigState(t)
	if err := WriteFileAtomic(ConfigPolicyPath("cfg-b"), []byte("bindngs: {}\n")); err != nil {
		t.Fatal(err)
	}
	r := &fakeReloader{}
	events := &eventRecorder{}
	watchWith(t, r, &PolicyBuilder{Events: events}, t.Logf)

	s.Links[0].Config = "cfg-b"
	if err := WithWriteLock(func() error { return SaveState(s) }); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a reload", func() bool { return r.count() > 0 })
	p := r.last()
	if len(p.Configs) != 0 || len(p.Links) != 1 || p.Links[0].ConfigID != "cfg-b" {
		t.Fatalf("reloaded policy = %+v, want the link on cfg-b and no config", p)
	}
	notAdded := events.of("config_not_added")
	if len(notAdded) != 1 || notAdded[0].Config != "cfg-b" || notAdded[0].Label != "web/prd" ||
		!strings.Contains(notAdded[0].Reason, ConfigPolicyPath("cfg-b")) {
		t.Fatalf("config_not_added events = %+v, want one for cfg-b that names its policy file", notAdded)
	}

	s.Passthrough = append(s.Passthrough, "example.com")
	if err := WithWriteLock(func() error { return SaveState(s) }); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a second reload", func() bool { return r.count() > 1 })
	if n := len(events.of("config_not_added")); n != 2 {
		t.Fatalf("after a second reload there are %d config_not_added events, want 2", n)
	}
}

// A config whose service token cannot be read is not served. The proxy library says
// so with config_not_added, as it does for any config whose secrets it cannot list.
func TestAConfigWhoseTokenCannotBeReadIsReportedNotAdded(t *testing.T) {
	twoConfigState(t)
	events := &eventRecorder{}
	policy, err := (&PolicyBuilder{Events: events}).Build()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := agentproxy.New(agentproxy.Config{
		ListenAddr: "127.0.0.1:0",
		MaskKey:    make([]byte, 32),
		Policy:     policy,
		DataDir:    t.TempDir(),
		LogWriter:  io.Discard,
		Events:     events,
		RunID:      "r_1",
	}); err != nil {
		t.Fatal(err)
	}
	notAdded := events.of("config_not_added")
	if len(notAdded) != 1 || notAdded[0].Config != "cfg-a" || !strings.Contains(notAdded[0].Reason, "service token") {
		t.Fatalf("config_not_added events = %+v, want one for cfg-a that names its service token", notAdded)
	}
}

func TestBuildPassesTheConfigsServiceToken(t *testing.T) {
	twoConfigState(t)
	if err := WriteFileAtomic(ConfigTokenPath("cfg-a"), []byte("dp.st.dev.abc\n")); err != nil {
		t.Fatal(err)
	}
	b := &PolicyBuilder{Base: models.ScopedOptions{APIHost: models.ScopedOption{Value: "http://127.0.0.1:8123"}}}
	p, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	if p.Configs[0].ServiceToken != "dp.st.dev.abc" || p.Configs[0].APIHost != "127.0.0.1:8123" {
		t.Fatalf("service token %q, API host %q", p.Configs[0].ServiceToken, p.Configs[0].APIHost)
	}
	if !slices.Contains(ServedFiles(), ConfigTokenPath("cfg-a")) {
		t.Fatal("the served config's token file is not watched, so a rotation would not reach the proxy")
	}
}

func TestAPIHostOf(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.doppler.com":      "api.doppler.com",
		"https://api.doppler.com:443":  "api.doppler.com",
		"https://api.example.com:8443": "api.example.com:8443",
		"http://127.0.0.1:8123":        "127.0.0.1:8123",
		"http://localhost":             "localhost:80",
		"http://localhost:80":          "localhost:80",
		"":                             "api.doppler.com",
		"not a url":                    "",
	} {
		if got := APIHostOf(in); got != want {
			t.Errorf("APIHostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildGivesNoServiceTokenItCannotUse(t *testing.T) {
	twoConfigState(t)
	var logged []string
	b := &PolicyBuilder{
		Base: models.ScopedOptions{APIHost: models.ScopedOption{Value: "https://api.doppler.com"}},
		Logf: func(format string, args ...any) { logged = append(logged, format) },
	}
	for i := 0; i < 3; i++ {
		p, err := b.Build()
		if err != nil {
			t.Fatal(err)
		}
		if p.Configs[0].ServiceToken != "" || p.Configs[0].APIHost != "" {
			t.Fatalf("with no token file the policy has token %q, host %q", p.Configs[0].ServiceToken, p.Configs[0].APIHost)
		}
	}
	if len(logged) != 1 {
		t.Fatalf("the missing token file was logged %d times: %q", len(logged), logged)
	}

	if err := WriteFileAtomic(ConfigTokenPath("cfg-a"), []byte("dp.st.dev.abc\n")); err != nil {
		t.Fatal(err)
	}
	b.Base.APIHost.Value = "not a url"
	p, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	if p.Configs[0].ServiceToken != "" || p.Configs[0].APIHost != "" {
		t.Fatalf("with no API host the policy has token %q, host %q", p.Configs[0].ServiceToken, p.Configs[0].APIHost)
	}
}

// A config served for the first time on a reload, such as one the link has just
// moved to with proxy use, gets its binding stubs and its names from Doppler, as a
// config served at start does.
func TestAReloadSyncsAConfigItServesForTheFirstTime(t *testing.T) {
	s := twoConfigState(t)
	api := &fakeSecretsAPI{secrets: map[string]string{"STRIPE_KEY": "sk_real", "DOPPLER_PROJECT": "shop", "DOPPLER_CONFIG": "prd"}}
	server := httptest.NewServer(api)
	defer server.Close()
	if err := WriteFileAtomic(ConfigTokenPath("cfg-b"), []byte("dp.st.prd.abc\n")); err != nil {
		t.Fatal(err)
	}
	r := &fakeReloader{}
	var mu sync.Mutex
	var logged []string
	logf := func(format string, args ...any) {
		mu.Lock()
		logged = append(logged, fmt.Sprintf(format, args...))
		mu.Unlock()
	}
	b := &PolicyBuilder{Base: models.ScopedOptions{APIHost: models.ScopedOption{Value: server.URL}}, Logf: logf}
	watchWith(t, r, b, logf)

	s.Links[0].Config = "cfg-b"
	if err := WithWriteLock(func() error { return SaveState(s) }); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a reload that serves cfg-b", func() bool {
		if r.count() == 0 {
			return false
		}
		_, ok := configSetOf(r.last(), "cfg-b")
		return ok
	})
	waitFor(t, "a stub for STRIPE_KEY in cfg-b's policy file", func() bool { return hasStub("cfg-b", "STRIPE_KEY") })
	waitFor(t, "cfg-b labelled with the names Doppler reports", func() bool {
		state, err := LoadState()
		c, _ := state.FindConfig("cfg-b")
		return err == nil && c != nil && c.Label() == "shop/prd"
	})
	mu.Lock()
	defer mu.Unlock()
	if !slices.ContainsFunc(logged, func(line string) bool { return strings.Contains(line, "added binding stubs") }) {
		t.Fatalf("logged %q", logged)
	}
}

// hasStub reports whether the policy file of config id mentions name.
func hasStub(id, name string) bool {
	data, _ := os.ReadFile(ConfigPolicyPath(id))
	return strings.Contains(string(data), name)
}

// secretsByToken is a secrets API that answers each config's service token with that
// config's secrets. hold, when set, is called with the token before each answer.
type secretsByToken struct {
	secrets map[string]map[string]string
	hold    func(token string)
}

func (s *secretsByToken) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if s.hold != nil {
		s.hold(token)
	}
	out := map[string]any{}
	for name, value := range s.secrets[token] {
		out[name] = map[string]any{"raw": value, "computed": value}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "secrets": out})
}

// threeConfigState is twoConfigState with a third config, cfg-c, and a service token
// for cfg-b and cfg-c, which the global link does not use.
func threeConfigState(t *testing.T) *ProxyState {
	t.Helper()
	s := twoConfigState(t)
	s.Configs = append(s.Configs, testConfig("cfg-c", "web", "stg"))
	if err := ScaffoldPolicyFile(ConfigPolicyPath("cfg-c"), "deny"); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(s); err != nil {
		t.Fatal(err)
	}
	for id, token := range map[string]string{"cfg-b": "dp.st.b", "cfg-c": "dp.st.c"} {
		if err := WriteFileAtomic(ConfigTokenPath(id), []byte(token+"\n")); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// A reload hands the proxy its new policy at once. The sync of a config it serves for
// the first time lists that config's secrets afterwards, so a slow API does not keep
// a moved link on the config it left.
func TestAReloadIsNotHeldBackByTheSync(t *testing.T) {
	s := threeConfigState(t)
	release := make(chan struct{})
	api := &secretsByToken{
		secrets: map[string]map[string]string{"dp.st.b": {"B_KEY": "b"}},
		hold:    func(string) { <-release },
	}
	server := httptest.NewServer(api)
	defer server.Close()
	b := &PolicyBuilder{Base: models.ScopedOptions{APIHost: models.ScopedOption{Value: server.URL}}}
	initial, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeReloader{}
	reload := ReloadOnChange(r, b, initial, t.Logf)

	s.Links[0].Config = "cfg-b"
	if err := WithWriteLock(func() error { return SaveState(s) }); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		reload()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("the reload waited for the API")
	}
	if _, ok := configSetOf(r.last(), "cfg-b"); !ok {
		t.Fatalf("reloaded policy = %+v, want cfg-b", r.last())
	}
	close(release)
	waitFor(t, "a stub for B_KEY in cfg-b's policy file", func() bool { return hasStub("cfg-b", "B_KEY") })
}

// A config is synced by the reload that first serves it, even when the save that
// makes it served lands while another config's sync is running.
func TestAConfigServedWhileASyncRunsIsSynced(t *testing.T) {
	s := threeConfigState(t)
	var once sync.Once
	api := &secretsByToken{secrets: map[string]map[string]string{"dp.st.b": {"B_KEY": "b"}, "dp.st.c": {"C_KEY": "c"}}}
	api.hold = func(token string) {
		if token != "dp.st.b" {
			return
		}
		once.Do(func() {
			c, err := s.NewLink("cfg-c", "/work/site", "now")
			if err != nil {
				t.Error(err)
				return
			}
			s.Links = append(s.Links, c)
			if err := WithWriteLock(func() error { return SaveState(s) }); err != nil {
				t.Error(err)
			}
		})
	}
	server := httptest.NewServer(api)
	defer server.Close()
	b := &PolicyBuilder{Base: models.ScopedOptions{APIHost: models.ScopedOption{Value: server.URL}}}
	initial, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeReloader{}
	reload := ReloadOnChange(r, b, initial, t.Logf)

	s.Links[0].Config = "cfg-b"
	if err := WithWriteLock(func() error { return SaveState(s) }); err != nil {
		t.Fatal(err)
	}
	reload()
	waitFor(t, "a stub for B_KEY in cfg-b's policy file", func() bool { return hasStub("cfg-b", "B_KEY") })
	// The watcher sees each save and reloads again until a reload changes nothing.
	waitFor(t, "a reload that serves cfg-c and its stub for C_KEY", func() bool {
		reload()
		_, served := configSetOf(r.last(), "cfg-c")
		return served && hasStub("cfg-c", "C_KEY")
	})
}

// A sync that fails after the secrets are listed, here on a policy file with no
// bindings section, is logged as a failed sync, not as a failed listing.
func TestAFailedStubSyncSaysWhatFailed(t *testing.T) {
	twoConfigState(t)
	api := &fakeSecretsAPI{secrets: map[string]string{"STRIPE_KEY": "sk_real"}}
	server := httptest.NewServer(api)
	defer server.Close()
	if err := WriteFileAtomic(ConfigTokenPath("cfg-a"), []byte("dp.st.dev.abc\n")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(ConfigPolicyPath("cfg-a"), []byte("unbound: deny\n")); err != nil {
		t.Fatal(err)
	}
	var logged []string
	b := &PolicyBuilder{
		Base: models.ScopedOptions{APIHost: models.ScopedOption{Value: server.URL}},
		Logf: func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) },
	}
	b.SyncServedStubs(context.Background(), []ConfigEntry{testConfig("cfg-a", "web", "dev")})
	if len(logged) != 1 || !strings.Contains(logged[0], "unable to sync the binding stubs of web/dev") || !strings.Contains(logged[0], "no bindings section") {
		t.Fatalf("logged %q", logged)
	}
}

// When the stubs are synced and only recording the names Doppler reports in proxy.yaml
// fails, the log says the stubs were added and that the names were not recorded.
func TestAStubSyncThatCannotRecordTheNamesSaysSo(t *testing.T) {
	twoConfigState(t)
	api := &fakeSecretsAPI{secrets: map[string]string{"STRIPE_KEY": "sk_real", "DOPPLER_PROJECT": "shop", "DOPPLER_CONFIG": "dev"}}
	server := httptest.NewServer(api)
	defer server.Close()
	if err := WriteFileAtomic(ConfigTokenPath("cfg-a"), []byte("dp.st.dev.abc\n")); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(StatePath(), []byte("not: [valid\n")); err != nil {
		t.Fatal(err)
	}
	var logged []string
	b := &PolicyBuilder{
		Base: models.ScopedOptions{APIHost: models.ScopedOption{Value: server.URL}},
		Logf: func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) },
	}
	b.SyncServedStubs(context.Background(), []ConfigEntry{testConfig("cfg-a", "web", "dev")})
	joined := strings.Join(logged, "\n")
	if !strings.Contains(joined, "added binding stubs for web/dev: STRIPE_KEY") ||
		!strings.Contains(joined, "unable to record in "+StatePath()+" the names Doppler reports for web/dev") ||
		strings.Contains(joined, "unable to sync the binding stubs") {
		t.Fatalf("logged %q", logged)
	}
}

// A secrets_changed event that reports names added or removed upstream syncs that
// config's binding stubs, on a goroutine of its own, so Emit returns while the sync
// waits on the API. One that reports only new values syncs nothing.
func TestSyncStubsOnChangeSyncsAConfigWhoseNamesChanged(t *testing.T) {
	threeConfigState(t)
	release := make(chan struct{})
	var mu sync.Mutex
	var tokens []string
	api := &secretsByToken{secrets: map[string]map[string]string{"dp.st.b": {"B_KEY": "b"}, "dp.st.c": {"C_KEY": "c"}}}
	api.hold = func(token string) {
		mu.Lock()
		tokens = append(tokens, token)
		mu.Unlock()
		<-release
	}
	server := httptest.NewServer(api)
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	next := &eventRecorder{}
	b := &PolicyBuilder{Base: models.ScopedOptions{APIHost: models.ScopedOption{Value: server.URL}}, Logf: func(string, ...any) {}}
	sink := b.SyncStubsOnChange(ctx, next)

	sink.Emit(agentproxy.Event{Type: eventSecretsChanged, Config: "cfg-c", Fields: map[string]string{"added": "", "removed": "", "values": "true"}})
	sink.Emit(agentproxy.Event{Type: eventSecretsChanged, Config: "cfg-b", Fields: map[string]string{"added": "B_KEY", "removed": "", "values": "false"}})
	waitFor(t, "a read of cfg-b's secrets", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return slices.Contains(tokens, "dp.st.b")
	})
	emitted := make(chan struct{})
	go func() {
		sink.Emit(agentproxy.Event{Type: eventSecretsChanged, Config: "cfg-b", Fields: map[string]string{"removed": "OLD_KEY"}})
		close(emitted)
	}()
	select {
	case <-emitted:
	case <-time.After(time.Second):
		t.Fatal("Emit waited for the stub sync")
	}
	close(release)
	waitFor(t, "a stub for B_KEY in cfg-b's policy file", func() bool { return hasStub("cfg-b", "B_KEY") })
	if got := len(next.of(eventSecretsChanged)); got != 3 {
		t.Errorf("next got %d secrets_changed events, want 3", got)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if slices.Contains(tokens, "dp.st.c") || hasStub("cfg-c", "C_KEY") {
		t.Errorf("a change of values alone synced cfg-c: read with %q", tokens)
	}
}
