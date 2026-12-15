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
	foldersPlaceholder  = "{{folders}}"
)

// What the notes say about a WebSocket or other upgraded connection, by the
// protocol_upgrades setting in proxy.yaml.
const (
	upgradesRefused = "A WebSocket or other upgraded connection is refused. Say which service needs it."
	upgradesAllowed = "A WebSocket or other upgraded connection is allowed, and a placeholder works in " +
		"the request that opens it. In a message sent over it after that, a placeholder is not replaced."
)

// NotesFolder is a linked folder under the folder a run started in, whose commands get
// its own config's placeholders when run through proxy run.
type NotesFolder struct {
	Dir    string
	Label  string
	Policy *ProxyConfig
}

// RenderAgentNotes fills the template's slots: the allowed destination for each bound
// secret in name order, from the agent's resolved proxy config, what happens to an
// upgraded connection, which allowUpgrades says proxy.yaml allows, and the linked
// folders under the run's start folder, each with how program runs a command there.
func RenderAgentNotes(cfg *ProxyConfig, allowUpgrades bool, folders []NotesFolder, program string) string {
	upgrades := upgradesRefused
	if allowUpgrades {
		upgrades = upgradesAllowed
	}
	notes := strings.Replace(agentNotesTemplate, bindingsPlaceholder, renderBindings(cfg), 1)
	notes = strings.Replace(notes, foldersPlaceholder, renderFolders(folders, program), 1)
	return strings.Replace(notes, upgradesPlaceholder, upgrades, 1)
}

func renderFolders(folders []NotesFolder, program string) string {
	if len(folders) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Folders with their own secrets\n\n")
	b.WriteString("These folders are linked to their own config, with its own secrets and the hosts each may reach:\n\n")
	for _, folder := range folders {
		b.WriteString("- " + folder.Dir + " (" + folder.Label + ")\n")
		lines := bindingLines(folder.Policy)
		if len(lines) == 0 {
			lines = []string{"No secret has an allowed destination yet."}
		}
		for _, line := range lines {
			b.WriteString("  - " + line + "\n")
		}
	}
	b.WriteString("\nRun every command in one of these folders, or in a folder inside it, through `" + program +
		" proxy run -- <command>`, for example `cd <folder> && " + program + " proxy run -- make test`. " +
		"The command then gets that folder's secrets in place of yours. A command run there " +
		"without it gets your secrets, not the folder's. A folder that is not listed gets yours.\n\n")
	return b.String()
}

func renderBindings(cfg *ProxyConfig) string {
	lines := bindingLines(cfg)
	if len(lines) == 0 {
		return "No secret has an allowed destination yet. Each is allowed on first use, by the user."
	}
	var b strings.Builder
	for _, line := range lines {
		b.WriteString("- " + line + "\n")
	}
	b.WriteString("\nAny other secret in your environment has no allowed destination yet; the user is asked on first use.")
	return b.String()
}

// bindingLines are the bound secrets of cfg in name order, each with its hosts.
func bindingLines(cfg *ProxyConfig) []string {
	names := make([]string, 0, len(cfg.Bindings))
	for name, rules := range cfg.Bindings {
		if len(rules) > 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	lines := make([]string, 0, len(names))
	for _, name := range names {
		hosts := make([]string, 0, len(cfg.Bindings[name]))
		for _, r := range cfg.Bindings[name] {
			hosts = append(hosts, r.Host)
		}
		lines = append(lines, name+": "+strings.Join(hosts, ", "))
	}
	return lines
}
