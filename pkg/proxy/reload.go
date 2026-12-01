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
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/DopplerHQ/cli/pkg/models"
	agentproxy "github.com/DopplerTest/agent-proxy"
)

// Reloader is an engine that can take a change of policy while it runs. Restarting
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
	// Logf reports a config that is left out, and the policy keys that are ignored.
	Logf func(string, ...any)

	mu      sync.Mutex
	sources map[string]*servedSource
	ignored map[string]string
}

type servedSource struct {
	*agentproxy.RefreshingSource
	inner ConfigSource
}

// PolicyFileError is a policy file that could not be loaded. Build still returns a
// policy with that config left out and its link kept, so the link authenticates and
// has no placeholders.
type PolicyFileError struct {
	Config ConfigEntry
	Err    error
}

func (e *PolicyFileError) Error() string {
	return fmt.Sprintf("config %s (%s) not added: %v", e.Config.ID, e.Config.Label(), e.Err)
}

func (e *PolicyFileError) Unwrap() error { return e.Err }

// Build reads the state and returns the policy to serve: the global link and the
// config it uses. With no global link the policy has no links, and the proxy refuses
// every connection. An error other than a *PolicyFileError means no policy.
func (b *PolicyBuilder) Build() (agentproxy.Policy, error) {
	state, err := LoadState()
	if err != nil {
		return agentproxy.Policy{}, err
	}
	policy := agentproxy.Policy{
		PassthroughHosts:      mergeHostLists(state.Passthrough, b.ExtraPassthrough),
		AllowProtocolUpgrades: state.ProtocolUpgrades == "tunnel",
	}
	link, ok := state.FindLink(state.GlobalLink)
	if !ok {
		b.keepSources(nil)
		return policy, nil
	}
	if err := os.MkdirAll(LinkDir(link.ID), 0o700); err != nil {
		return agentproxy.Policy{}, err
	}
	policy.Links = []agentproxy.Link{{ID: link.ID, Token: link.Token, ConfigID: link.Config, EnvPath: LinkEnvPath(link.ID)}}

	entry, _ := state.FindConfig(link.Config)
	policyPath := ConfigPolicyPath(entry.ID)
	// The config is still in proxy.yaml when its policy file fails to load, so its
	// source and the snapshot in it are kept for when the file is fixed.
	b.keepSources([]string{entry.ID})
	cfg, ignored, err := LoadPolicyFile(policyPath)
	if err != nil {
		return policy, &PolicyFileError{Config: *entry, Err: err}
	}
	b.reportIgnored(policyPath, ignored)
	binding, err := cfg.BindingResolver()
	if err != nil {
		return policy, &PolicyFileError{Config: *entry, Err: err}
	}
	policy.Configs = []agentproxy.ConfigSet{{
		ID:          entry.ID,
		Label:       entry.Label(),
		Secrets:     b.source(*entry),
		Binding:     binding,
		Methods:     cfg.MethodConfigs(),
		PassByValue: cfg.PassByValue,
	}}
	// The config's service token, which its links get a DOPPLER_TOKEN placeholder for,
	// honored only toward the API host the config is read from.
	if token, apiHost := b.serviceToken(*entry); token != "" && apiHost != "" {
		policy.Configs[0].ServiceToken, policy.Configs[0].APIHost = token, apiHost
	}
	return policy, nil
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
	inner := SourceForConfig(entry, b.Base)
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
		return nil, nil, err
	}
	return syncStubNames(entry, names, src.inner)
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
		if err != nil {
			return err
		}
		if c, ok := state.FindConfig(entry.ID); ok {
			c.Project, c.Config = project, config
			return SaveState(state)
		}
		return nil
	})
	return added, removed, err
}

// ServedConfig is the config the global link uses, if there is one.
func ServedConfig(state *ProxyState) (*ConfigEntry, bool) {
	link, ok := state.FindLink(state.GlobalLink)
	if !ok {
		return nil, false
	}
	return state.FindConfig(link.Config)
}

// ServedFiles are the files a running proxy watches: proxy.yaml, and the policy file
// and the token file of the config it serves, so a rotated token reaches the proxy.
func ServedFiles() []string {
	files := []string{StatePath()}
	if state, err := LoadState(); err == nil {
		if entry, ok := ServedConfig(state); ok {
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
//
// A file that does not load leaves the running policy as it is and says why, with one
// exception: when the link has moved to a config whose policy file does not load, the
// link is served with no config, as proxy start does, so it never keeps the values of
// the config it left.
func ReloadOnChange(r Reloader, b *PolicyBuilder, initial agentproxy.Policy, logf func(string, ...any)) func() {
	served := servedConfigID(initial)
	return func() {
		policy, err := b.Build()
		var fileErr *PolicyFileError
		if errors.As(err, &fileErr) && fileErr.Config.ID != served {
			logf("agent-proxy: %v. The link is served with no config until the file loads", fileErr)
		} else if err != nil {
			logf("agent-proxy: the policy was not reloaded: %v", err)
			return
		}
		if err := r.Reload(policy); err != nil {
			logf("agent-proxy: the policy was not reloaded: %v", err)
			return
		}
		served = servedConfigID(policy)
	}
}

// servedConfigID is the ID of the config a policy serves, or "" for none.
func servedConfigID(p agentproxy.Policy) string {
	if len(p.Configs) == 0 {
		return ""
	}
	return p.Configs[0].ID
}

// LabelOf names a policy's served configs for a log line.
func LabelOf(p agentproxy.Policy) string {
	labels := make([]string, 0, len(p.Configs))
	for _, c := range p.Configs {
		labels = append(labels, c.Label)
	}
	return strings.Join(labels, ", ")
}
