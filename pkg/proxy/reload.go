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
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DopplerHQ/cli/pkg/models"
	agentproxy "github.com/DopplerTest/agent-proxy"
)

// Reloader is a proxy that can take a change of policy while it runs. Restarting
// the proxy instead would drop the first-use bindings and brokered tokens it holds.
type Reloader interface {
	Reload(agentproxy.Policy) error
}

// PolicyBuilder turns proxy.yaml and the policy files into the policy the proxy
// serves. It keeps one refreshing source for each config ID across builds, so a
// rebuild does not throw away a config's snapshot.
type PolicyBuilder struct {
	// Base supplies the API host and TLS setting the configs are read with.
	Base models.ScopedOptions
	// ExtraPassthrough are the --passthrough hosts, added to proxy.yaml's.
	ExtraPassthrough []string
	// Logf reports what has no event, such as a policy key that is ignored.
	Logf func(string, ...any)
	// Events receives a config_not_added event for each config left out, and a
	// secret_skipped event for each secret name that cannot be served.
	Events agentproxy.EventSink

	mu      sync.Mutex
	sources map[string]*servedSource
	ignored map[string]string
}

type servedSource struct {
	*agentproxy.RefreshingSource
	inner ConfigSource
}

// PolicyFileError is a policy file that could not be loaded. Build still returns a
// policy with that config left out and its links kept, so the links authenticate and
// have no placeholders.
type PolicyFileError struct {
	Config ConfigEntry
	Err    error
}

func (e *PolicyFileError) Error() string {
	return fmt.Sprintf("config %s (%s) not added: %v", e.Config.ID, e.Config.Label(), e.Err)
}

func (e *PolicyFileError) Unwrap() error { return e.Err }

// PolicyFileErrors are the policy files one Build could not load, one for each config.
type PolicyFileErrors []*PolicyFileError

func (e PolicyFileErrors) Error() string {
	texts := make([]string, len(e))
	for i, err := range e {
		texts[i] = err.Error()
	}
	return strings.Join(texts, "; ")
}

func (e PolicyFileErrors) Unwrap() []error {
	errs := make([]error, len(e))
	for i, err := range e {
		errs[i] = err
	}
	return errs
}

// Build reads the state and returns the policy to serve: every link, and every config
// a link uses. With no links the policy has none, and the proxy refuses every
// connection. A config whose policy file does not load is left out and its links are
// kept, and the error is a PolicyFileErrors that names each such config. Any other
// error means no policy.
func (b *PolicyBuilder) Build() (agentproxy.Policy, error) {
	policy, _, err := b.build()
	return policy, err
}

// build is Build, and also returns the configs the policy is built for, as the one
// read of proxy.yaml it built from has them.
func (b *PolicyBuilder) build() (agentproxy.Policy, []ConfigEntry, error) {
	state, err := LoadState()
	if err != nil {
		return agentproxy.Policy{}, nil, err
	}
	policy := agentproxy.Policy{
		PassthroughHosts:      mergeHostLists(state.Passthrough, b.ExtraPassthrough),
		AllowProtocolUpgrades: state.ProtocolUpgrades == "tunnel",
	}
	for _, link := range state.Links {
		if err := os.MkdirAll(LinkDir(link.ID), 0o700); err != nil {
			return agentproxy.Policy{}, nil, err
		}
		policy.Links = append(policy.Links, agentproxy.Link{ID: link.ID, Token: link.Token, ConfigID: link.Config, EnvPath: LinkEnvPath(link.ID)})
	}

	served := ServedConfigs(state)
	ids := make([]string, len(served))
	for i, entry := range served {
		ids[i] = entry.ID
	}
	// A config is still in proxy.yaml when its policy file fails to load, so its
	// source and the snapshot in it are kept for when the file is fixed.
	b.keepSources(ids)
	var fileErrs PolicyFileErrors
	for _, entry := range served {
		set, err := b.configSet(entry)
		if err != nil {
			fileErrs = append(fileErrs, &PolicyFileError{Config: entry, Err: err})
			continue
		}
		policy.Configs = append(policy.Configs, set)
	}
	if len(fileErrs) > 0 {
		return policy, served, fileErrs
	}
	return policy, served, nil
}

// configSet is what the proxy serves for entry, built from its policy file.
func (b *PolicyBuilder) configSet(entry ConfigEntry) (agentproxy.ConfigSet, error) {
	policyPath := ConfigPolicyPath(entry.ID)
	cfg, ignored, err := LoadPolicyFile(policyPath)
	if err != nil {
		return agentproxy.ConfigSet{}, err
	}
	b.reportIgnored(policyPath, ignored)
	binding, err := cfg.BindingResolver()
	if err != nil {
		return agentproxy.ConfigSet{}, err
	}
	set := agentproxy.ConfigSet{
		ID:          entry.ID,
		Label:       entry.Label(),
		Secrets:     b.source(entry),
		Binding:     binding,
		Methods:     cfg.MethodConfigs(),
		PassByValue: cfg.PassByValue,
	}
	// The config's service token, which its links get a DOPPLER_TOKEN placeholder for,
	// honored only toward the API host the config is read from.
	if token, apiHost := b.serviceToken(entry); token != "" && apiHost != "" {
		set.ServiceToken, set.APIHost = token, apiHost
	}
	return set, nil
}

// reportIgnored logs the keys of a policy file that are not read, once for each
// version of that list, so a save of the file does not repeat the lines.
func (b *PolicyBuilder) reportIgnored(path string, ignored []string) {
	b.reportOnce(path, strings.Join(ignored, ","), func() {
		for _, name := range ignored {
			b.logf("agent-proxy: %s is not read from %s. Set it in %s", name, path, StatePath())
		}
	})
}

// reportOnce calls report when what has changed since the last call for key, so a
// rebuild does not repeat a log line.
func (b *PolicyBuilder) reportOnce(key, what string, report func()) {
	b.mu.Lock()
	if b.ignored == nil {
		b.ignored = map[string]string{}
	}
	last, seen := b.ignored[key]
	b.ignored[key] = what
	b.mu.Unlock()
	if !seen || last != what {
		report()
	}
}

func (b *PolicyBuilder) source(entry ConfigEntry) *servedSource {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sources == nil {
		b.sources = map[string]*servedSource{}
	}
	if s, ok := b.sources[entry.ID]; ok {
		return s
	}
	var inner *dopplerSource
	inner = sourceForConfig(entry, b.Base, func(names []string) { b.reportInvalidNames(entry, inner, names) })
	s := &servedSource{
		RefreshingSource: agentproxy.NewRefreshingSource(inner, agentproxy.RefreshOptions{Logf: b.Logf}),
		inner:            inner,
	}
	b.sources[entry.ID] = s
	return s
}

// serviceToken returns entry's service token and the API host it is read from, as
// host or host:port. A token file that cannot be read, or an API host that is not a
// URL, gives no token, so the config's links get no DOPPLER_TOKEN placeholder.
func (b *PolicyBuilder) serviceToken(entry ConfigEntry) (string, string) {
	data, err := os.ReadFile(ConfigTokenPath(entry.ID))
	if err != nil {
		b.reportOnce("token:"+entry.ID, err.Error(), func() {
			b.logf("agent-proxy: the service token of %s cannot be read, so its links get no DOPPLER_TOKEN: %v", entry.Label(), err)
		})
		return "", ""
	}
	b.reportOnce("token:"+entry.ID, "", func() {})
	return strings.TrimSpace(string(data)), APIHostOf(b.Base.APIHost.Value)
}

// APIHostOf is the host and port of an API URL such as https://api.doppler.com, with
// the port left out only for https on 443.
func APIHostOf(apiURL string) string {
	if apiURL == "" {
		apiURL = "https://api.doppler.com"
	}
	u, err := url.Parse(apiURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	// The library reads a bare host as port 443, so only https on 443 leaves the port out.
	switch {
	case u.Scheme == "https" && (u.Port() == "" || u.Port() == "443"):
		return u.Hostname()
	case u.Port() == "" && u.Scheme == "http":
		return net.JoinHostPort(u.Hostname(), "80")
	}
	return u.Host
}

// keepSources drops the sources of configs no longer served.
func (b *PolicyBuilder) keepSources(ids []string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for id := range b.sources {
		keep := false
		for _, k := range ids {
			keep = keep || k == id
		}
		if !keep {
			delete(b.sources, id)
		}
	}
}

// SyncStubs syncs the binding stubs of entry, a config the proxy serves. It lists
// the names through the proxy's own source, which keeps them as its first snapshot.
func (b *PolicyBuilder) SyncStubs(ctx context.Context, entry ConfigEntry) (added, removed []string, err error) {
	src := b.source(entry)
	names, err := src.List(ctx)
	if err != nil {
		return nil, nil, &stubSyncError{step: "list the secrets of", err: err}
	}
	return syncStubNames(entry, names, src.inner)
}

// stubSyncError is a sync of binding stubs that failed at one step, which step names
// for a log line, as in "unable to <step> web/dev". Its text is the error alone.
type stubSyncError struct {
	step string
	err  error
}

func (e *stubSyncError) Error() string { return e.err.Error() }
func (e *stubSyncError) Unwrap() error { return e.err }

// SyncServedStubs syncs the binding stubs of each config in entries, as a config
// first served does, and logs what changed. The configs are listed at the same time,
// so a slow API delays the caller by one listing, not one for each config.
func (b *PolicyBuilder) SyncServedStubs(ctx context.Context, entries []ConfigEntry) {
	var syncs sync.WaitGroup
	for _, entry := range entries {
		syncs.Add(1)
		go func() {
			defer syncs.Done()
			added, removed, err := b.SyncStubs(ctx, entry)
			if err != nil {
				step := "sync the binding stubs of"
				var failed *stubSyncError
				if errors.As(err, &failed) {
					step = failed.step
				}
				b.logf("agent-proxy: unable to %s %s: %v", step, entry.Label(), err)
			}
			if len(added) > 0 {
				b.logf("agent-proxy: added binding stubs for %s: %s", entry.Label(), strings.Join(added, ", "))
			}
			if len(removed) > 0 {
				b.logf("agent-proxy: removed stale binding stubs for %s: %s", entry.Label(), strings.Join(removed, ", "))
			}
		}()
	}
	syncs.Wait()
}

// SyncStubsOnChange returns a sink that hands each event to next, and syncs the
// binding stubs of a config when a secrets_changed event reports names added or
// removed upstream, as a config first served does. The proxy emits while it holds its
// reload lock, and a sync writes the policy file a reload reads, so Emit only queues
// the config and one goroutine runs the syncs until ctx ends.
func (b *PolicyBuilder) SyncStubsOnChange(ctx context.Context, next agentproxy.EventSink) agentproxy.EventSink {
	sink := &stubSyncSink{next: next, wake: make(chan struct{}, 1), pending: map[string]bool{}}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-sink.wake:
			}
			state, err := LoadState()
			if err != nil {
				b.logf("agent-proxy: unable to sync the binding stubs of configs whose secrets changed: %v", err)
				continue
			}
			var entries []ConfigEntry
			for _, id := range sink.take() {
				if entry, ok := state.FindConfig(id); ok {
					entries = append(entries, *entry)
				}
			}
			b.SyncServedStubs(ctx, entries)
		}
	}()
	return sink
}

// stubSyncSink is the sink SyncStubsOnChange returns. pending are the IDs of the
// configs waiting for a sync, and wake is sent to when one is added.
type stubSyncSink struct {
	next agentproxy.EventSink
	wake chan struct{}

	mu      sync.Mutex
	pending map[string]bool
}

func (s *stubSyncSink) Emit(ev agentproxy.Event) {
	s.next.Emit(ev)
	if ev.Type != eventSecretsChanged || ev.Fields["added"] == "" && ev.Fields["removed"] == "" {
		return
	}
	s.mu.Lock()
	s.pending[ev.Config] = true
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// take returns the pending config IDs and clears them.
func (s *stubSyncSink) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	ids := slices.Sorted(maps.Keys(s.pending))
	clear(s.pending)
	return ids
}

// SyncBindingStubs lists entry's secret names once with src, adds a binding stub for
// each new name and removes the stubs of names that are gone. When Doppler reports new
// project or config names, it records them in proxy.yaml.
func SyncBindingStubs(ctx context.Context, entry ConfigEntry, src ConfigSource) (added, removed []string, err error) {
	names, err := src.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	return syncStubNames(entry, names, src)
}

func syncStubNames(entry ConfigEntry, names []string, src ConfigSource) (added, removed []string, err error) {
	err = WithWriteLock(func() error {
		path := ConfigPolicyPath(entry.ID)
		if added, err = MergeBindingStubs(path, names); err != nil {
			return err
		}
		if removed, err = PruneBindingStubs(path, names); err != nil {
			return err
		}
		project, config := src.Names()
		if project == "" || config == "" || (project == entry.Project && config == entry.Config) {
			return nil
		}
		state, err := LoadState()
		if err == nil {
			if c, ok := state.FindConfig(entry.ID); ok {
				c.Project, c.Config = project, config
				err = SaveState(state)
			}
		}
		if err != nil {
			return &stubSyncError{step: fmt.Sprintf("record in %s the names Doppler reports for", StatePath()), err: err}
		}
		return nil
	})
	return added, removed, err
}

// ServedConfigs are the configs a running proxy serves: every config a link uses, in
// the order proxy.yaml lists them. A config no link uses is not served.
func ServedConfigs(state *ProxyState) []ConfigEntry {
	var out []ConfigEntry
	for _, c := range state.Configs {
		if len(state.LinksFor(c.ID)) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// ServedFiles are the files a running proxy watches: proxy.yaml, and the policy file
// and the token file of each config it serves, so a rotated token reaches the proxy.
func ServedFiles() []string {
	files := []string{StatePath()}
	if state, err := LoadState(); err == nil {
		for _, entry := range ServedConfigs(state) {
			files = append(files, ConfigPolicyPath(entry.ID), ConfigTokenPath(entry.ID))
		}
	}
	return files
}

func (b *PolicyBuilder) logf(format string, args ...any) {
	if b.Logf != nil {
		b.Logf(format, args...)
	}
}

// ReportNotAdded says that the config of err is left out of the policy, with a
// config_not_added event, which the app reads, and which the log shows as a line.
func (b *PolicyBuilder) ReportNotAdded(err *PolicyFileError) {
	b.emit(agentproxy.Event{Type: eventConfigNotAdded, Config: err.Config.ID, Label: err.Config.Label(), Reason: err.Err.Error()})
}

// reportServedAsBefore says that the config of err keeps the policy it is served with,
// because its policy file no longer loads. The event is refresh_failed, the event
// contract's one type for a config that keeps serving what it had.
func (b *PolicyBuilder) reportServedAsBefore(err *PolicyFileError) {
	reason := fmt.Sprintf("%v. Its policy is served as before until the file loads", err.Err)
	b.emit(agentproxy.Event{Type: eventRefreshFailed, Config: err.Config.ID, Label: err.Config.Label(), Reason: reason})
}

// reportInvalidNames emits secret_skipped for each name in names that entry's config
// has not reported before, labelled with the names Doppler gave the config on the load
// that left it out.
func (b *PolicyBuilder) reportInvalidNames(entry ConfigEntry, src ConfigSource, names []string) {
	label := entry.Label()
	if project, config := src.Names(); project != "" && config != "" {
		label = ConfigEntry{Project: project, Config: config}.Label()
	}
	for _, name := range names {
		b.reportOnce("skipped:"+entry.ID+":"+name, "", func() {
			b.emit(agentproxy.Event{Type: eventSecretSkipped, Config: entry.ID, Label: label, Secret: name, Reason: invalidNameReason})
		})
	}
}

func (b *PolicyBuilder) emit(ev agentproxy.Event) {
	if b.Events != nil {
		b.Events.Emit(ev)
	}
}

// FilesWatcher notices when one of a set of files changes, so a running proxy takes
// what was saved without a restart.
type FilesWatcher struct {
	paths   func() []string
	last    map[string][]byte
	missing map[string]bool
}

// NewFilesWatcher watches the files paths returns, from their contents now, so only
// a later change is reported. paths is called on each check, so the set can change.
func NewFilesWatcher(paths func() []string) *FilesWatcher {
	w := &FilesWatcher{paths: paths, last: map[string][]byte{}, missing: map[string]bool{}}
	w.Check()
	return w
}

// Check reports whether any watched file's contents differ from the last ones seen,
// and names each watched file that has disappeared, once. A blank file is not a
// change: an editor that replaces a file leaves it briefly empty.
func (w *FilesWatcher) Check() (changed bool, gone []string) {
	for _, path := range w.paths() {
		data, err := os.ReadFile(path)
		if err != nil {
			if _, seen := w.last[path]; seen && !w.missing[path] {
				gone = append(gone, path)
			}
			w.missing[path] = true
			continue
		}
		w.missing[path] = false
		if len(bytes.TrimSpace(data)) == 0 {
			continue
		}
		if last, seen := w.last[path]; !seen || !bytes.Equal(last, data) {
			changed = changed || seen
			w.last[path] = data
		}
	}
	return changed, gone
}

// Watch calls change each time a watched file changes, and gone for a file that has
// disappeared, until ctx ends, checking every interval.
func (w *FilesWatcher) Watch(ctx context.Context, interval time.Duration, change func(), gone func(path string)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, missing := w.Check()
			for _, path := range missing {
				gone(path)
			}
			if changed {
				change()
			}
		}
	}
}

// ReloadOnChange is what a running proxy does when a watched file changes: it builds
// the policy again and hands it to r. initial is the policy the proxy started with.
// Each config that a reload serves for the first time, such as one a link has just
// moved to, then has its binding stubs and names synced, as proxy start does for the
// configs it serves. The sync runs after the reload, so a slow Doppler API never
// holds the new policy back, and it covers exactly the configs that reload added, so
// a save made while it runs is synced by the reload that serves it.
//
// A policy file that does not load leaves that config as the proxy serves it now, and
// says why with a refresh_failed event. A config the proxy does not serve yet, such as
// one a link has just moved to, is left out with a config_not_added event, as proxy
// start does, so the link has no placeholders until the file loads and never keeps
// the values of the config it left. Any other error leaves the running policy as it is.
func ReloadOnChange(r Reloader, b *PolicyBuilder, initial agentproxy.Policy, logf func(string, ...any)) func() {
	running := initial
	return func() {
		policy, served, err := b.build()
		var fileErrs PolicyFileErrors
		if err != nil && !errors.As(err, &fileErrs) {
			logf("agent-proxy: the policy was not reloaded: %v", err)
			return
		}
		for _, fileErr := range fileErrs {
			if set, ok := configSetOf(running, fileErr.Config.ID); ok {
				policy.Configs = append(policy.Configs, set)
				b.reportServedAsBefore(fileErr)
			} else {
				b.ReportNotAdded(fileErr)
			}
		}
		if err := r.Reload(policy); err != nil {
			logf("agent-proxy: the policy was not reloaded: %v", err)
			return
		}
		var first []ConfigEntry
		for _, entry := range served {
			_, now := configSetOf(policy, entry.ID)
			_, before := configSetOf(running, entry.ID)
			if now && !before {
				first = append(first, entry)
			}
		}
		running = policy
		if len(first) > 0 {
			go b.SyncServedStubs(context.Background(), first)
		}
	}
}

// configSetOf returns the config with this ID in p.
func configSetOf(p agentproxy.Policy, id string) (agentproxy.ConfigSet, bool) {
	for _, c := range p.Configs {
		if c.ID == id {
			return c, true
		}
	}
	return agentproxy.ConfigSet{}, false
}

// LabelOf names a policy's served configs for a log line.
func LabelOf(p agentproxy.Policy) string {
	labels := make([]string, 0, len(p.Configs))
	for _, c := range p.Configs {
		labels = append(labels, c.Label)
	}
	return strings.Join(labels, ", ")
}
