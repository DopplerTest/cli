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
	_ "embed"
	"sort"
	"strings"
)

// The notes the agent is given at the start of a run live in notes.md so the
// prose is reviewed as prose. They say enough to do real work accurately, and nothing
// that helps an agent misbehave: what a placeholder is and how to use one, which
// destination each secret may reach, and what a refusal looks like and the one correct
// response to it.
//
// Deliberately absent: the passthrough list (the hosts the proxy does not inspect are a
// map to the exit), how injection or scrubbing work, the proxy address or credential,
// where the proxy keeps its files, and any vocabulary of ways around the proxy. On the
// user's machine nothing stops a request that skips the proxy, and only the
// placeholders keep a real value from the agent, so the notes must not suggest one.
// TestAgentNotesNeverHelpAnAgentMisbehave holds that line.
//
//go:embed notes.md
var agentNotesTemplate string

const (
	bindingsPlaceholder = "{{bindings}}"
	upgradesPlaceholder = "{{upgrades}}"
)

// What the notes say about a WebSocket or other upgraded connection, by the
// protocol_upgrades setting in proxy.yaml.
const (
	upgradesRefused = "A WebSocket or other upgraded connection is refused. Say which service needs it."
	upgradesAllowed = "A WebSocket or other upgraded connection is allowed, and a placeholder works in " +
		"the request that opens it. In a message sent over it after that, a placeholder is not replaced."
)

// RenderAgentNotes fills the template's slots: the allowed destination for each bound
// secret in name order, from the agent's resolved proxy config, and what happens to an
// upgraded connection, which allowUpgrades says proxy.yaml allows.
func RenderAgentNotes(cfg *ProxyConfig, allowUpgrades bool) string {
	upgrades := upgradesRefused
	if allowUpgrades {
		upgrades = upgradesAllowed
	}
	notes := strings.Replace(agentNotesTemplate, bindingsPlaceholder, renderBindings(cfg), 1)
	return strings.Replace(notes, upgradesPlaceholder, upgrades, 1)
}

func renderBindings(cfg *ProxyConfig) string {
	names := make([]string, 0, len(cfg.Bindings))
	for name, rules := range cfg.Bindings {
		if len(rules) > 0 {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "No secret has an allowed destination yet. Each is allowed on first use, by the user."
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		hosts := make([]string, 0, len(cfg.Bindings[name]))
		for _, r := range cfg.Bindings[name] {
			hosts = append(hosts, r.Host)
		}
		b.WriteString("- " + name + ": " + strings.Join(hosts, ", ") + "\n")
	}
	b.WriteString("\nAny other secret in your environment has no allowed destination yet; the user is asked on first use.")
	return b.String()
}
