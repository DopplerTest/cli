/*
Copyright © 2026 Doppler <support@doppler.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package proxy

import (
	"strings"
	"testing"

	agentproxy "github.com/DopplerTest/agent-proxy"
)

func notesFixture() *ProxyConfig {
	return &ProxyConfig{
		Passthrough: []string{"api.anthropic.com", "console.anthropic.com"},
		Bindings: map[string][]agentproxy.Rule{
			"STRIPE_KEY":   {{Host: "api.stripe.com"}},
			"GITHUB_TOKEN": {{Host: "api.github.com"}, {Host: "uploads.github.com", Paths: []string{"/repos/**"}}},
		},
	}
}

// notesText renders the notes as one line, so where the prose wraps does not decide
// what a test finds in it.
func notesText(cfg *ProxyConfig) string {
	return strings.Join(strings.Fields(RenderAgentNotes(cfg, false, nil, "doppler")), " ")
}

func TestAgentNotesSayWhatTheAgentNeeds(t *testing.T) {
	n := notesText(notesFixture())
	for _, want := range []string{
		"dp.mask.",                 // what a placeholder looks like
		"exactly as you find them", // how to use one
		"do not put one in a URL, query string, or request body", // where one is refused
		"GITHUB_TOKEN: api.github.com, uploads.github.com",       // allowed destinations, hosts joined
		"STRIPE_KEY: api.stripe.com",
		"Any other secret",                                         // the rest have no destination yet
		"Doppler agent-proxy refused",                              // how a refusal looks
		"Tell the user",                                            // the correct response to one
		"The AWS CLI and SDKs show",                                // a 403 with no body is the same refusal
		"waiting for them to approve",                              // what to say while the user decides
		"try the request again",                                    // once the user has approved
		"approve one request only",                                 // an Allow Once approval covers one request
		"set the policy for secrets with no binding to \"Ask me\"", // the remedy when nobody is asked
		"do the task the way you would anywhere else",              // the proxy is not the job
		"Do not ask the user for a credential's value",             // the agent never needs a real one
		"do not use it",                                            // a credential pasted into the conversation
		"a refusal is the user's decision",                         // never route around one
		"AWS requests are signed for you",                          // so the agent never signs one itself
		"either AWS key",                                           // a one-off call works with either half
		"Never compute an AWS signature yourself",                  // the placeholders cannot sign anyway
		"client secret's placeholder",                              // an OAuth client's token is supplied
		"WebSocket",                                                // an upgraded connection is refused
		"HTTPS remotes",                                            // a placeholder does not work with git over SSH
		"git -c credential.helper= -c credential.helper='!f()",     // git over HTTPS with the token, for one command
		"whichever variable holds the token",                       // the example names one variable only
		"A request body over 1 MiB is refused",                     // so a large upload fails
		"Splitting the upload does not help",                       // when the tool decides the body
		"only they can change how the proxy handles that host",     // the user's remedy, in the app
		"do not try to change it yourself",                         // the agent never changes the proxy
	} {
		if !strings.Contains(n, want) {
			t.Errorf("notes should contain %q\n%s", want, n)
		}
	}
	// Bindings are listed in name order so the text is stable between runs.
	if strings.Index(n, "GITHUB_TOKEN:") > strings.Index(n, "STRIPE_KEY:") {
		t.Error("bindings should be listed in name order")
	}
}

func TestAgentNotesNeverHelpAnAgentMisbehave(t *testing.T) {
	cfg := notesFixture()
	n := strings.ToLower(notesText(cfg))
	// Blind-tunneled hosts are the one route the proxy does not inspect; naming them
	// would be a map to the exit. Mechanism details and evasion vocabulary likewise.
	for _, host := range cfg.Passthrough {
		if strings.Contains(n, strings.ToLower(host)) {
			t.Errorf("notes must not name the passthrough host %q", host)
		}
	}
	// The agent runs on the user's machine, where a request can skip the proxy and the
	// proxy's own files are readable. The notes say neither how nor where.
	for _, banned := range []string{"passthrough", "tunnel", "inspect", "config.yaml", "dns", "port ", "ip address", "header-only", "scrub", "http_proxy", "https_proxy", "no_proxy", "bypass", ".doppler"} {
		if strings.Contains(n, banned) {
			t.Errorf("notes must not mention %q", banned)
		}
	}
}

// The agent runs on the user's machine, so nothing the sandbox used to give it is
// described: no home volume, no mounted directories, no missing root.
func TestAgentNotesDoNotDescribeASandbox(t *testing.T) {
	n := strings.ToLower(notesText(notesFixture()))
	for _, gone := range []string{"sandbox", "container", "docker", "/workspace", "/home/agent", "mounted", "without root", "browser"} {
		if strings.Contains(n, gone) {
			t.Errorf("notes must not mention %q", gone)
		}
	}
}

// The agent shares the user's home. A placeholder saved in a config file, or a login
// command that changes git's credential helper, would reach every shell outside the run.
func TestAgentNotesKeepPlaceholdersOutOfTheUsersFiles(t *testing.T) {
	n := notesText(notesFixture())
	for _, want := range []string{
		"on the command line of the one command that needs it",
		"Do not save a placeholder into a config file",
		"do not run a login or setup command that stores one",
		"Those files belong to the user and are read outside this session",
		"git does not read from, or save into, a credential store the user has set up",
		"Nothing is saved this way",
	} {
		if !strings.Contains(n, want) {
			t.Errorf("notes should contain %q\n%s", want, n)
		}
	}
	for _, banned := range []string{"setup-git", "in a tool's config file", "in its login command", "--global"} {
		if strings.Contains(n, banned) {
			t.Errorf("notes must not mention %q", banned)
		}
	}
}

// sentencesAbout returns the sentences of the notes that hold word, and the one after
// each, which is where a sentence's instruction can continue.
func sentencesAbout(notes, word string) string {
	sentences := strings.SplitAfter(notes, ". ")
	var out []string
	for i, s := range sentences {
		if strings.Contains(s, word) {
			out = append(out, s)
			if i+1 < len(sentences) {
				out = append(out, sentences[i+1])
			}
		}
	}
	return strings.Join(out, "")
}

// Upgraded connections are allowed or refused for the whole proxy, by protocol_upgrades
// in proxy.yaml, and no command or screen changes that. The notes say what the setting
// does, and never send the user looking for an approval that does not exist.
func TestAgentNotesSayWhatHappensToAnUpgrade(t *testing.T) {
	for _, c := range []struct {
		allow      bool
		want, gone []string
	}{
		{false, []string{"is refused", "Say which service needs it"}, []string{"is allowed"}},
		{true, []string{"is allowed", "works in the request that opens it", "is not replaced"}, []string{"refused"}},
	} {
		n := strings.Join(strings.Fields(RenderAgentNotes(notesFixture(), c.allow, nil, "doppler")), " ")
		about := sentencesAbout(n, "upgraded connection")
		if about == "" || strings.Contains(n, "{{") {
			t.Fatalf("allow %v: the notes say nothing of an upgraded connection\n%s", c.allow, n)
		}
		for _, want := range c.want {
			if !strings.Contains(about, want) {
				t.Errorf("allow %v: %q should say %q", c.allow, about, want)
			}
		}
		for _, gone := range append(c.gone, "approve", "allowed it", "for this agent", "tunnel", "inspect") {
			if strings.Contains(about, gone) {
				t.Errorf("allow %v: %q should not say %q", c.allow, about, gone)
			}
		}
	}
}

func TestAgentNotesWithNoBindings(t *testing.T) {
	n := notesText(&ProxyConfig{Passthrough: []string{"api.anthropic.com"}})
	if !strings.Contains(n, "No secret has an allowed destination yet") {
		t.Fatalf("empty bindings should be stated plainly:\n%s", n)
	}
	if strings.Contains(n, "anthropic") {
		t.Fatal("still must not name passthrough hosts")
	}
}

// The linked folders under the run's start folder are listed with their configs and
// hosts, with the one way to give a command a folder's secrets. With none, the notes
// have no such section.
func TestAgentNotesListTheRunsLinkedFolders(t *testing.T) {
	folders := []NotesFolder{
		{Dir: "/src/server/tokens-server", Label: "tokens/dev", Policy: &ProxyConfig{Bindings: map[string][]agentproxy.Rule{"VAULT_KEY": {{Host: "vault.example.com"}}}}},
		{Dir: "/src/server/worker", Label: "worker/dev", Policy: &ProxyConfig{}},
	}
	n := strings.Join(strings.Fields(RenderAgentNotes(notesFixture(), false, folders, "doppler-agent")), " ")
	for _, want := range []string{
		"## Folders with their own secrets",
		"- /src/server/tokens-server (tokens/dev) - VAULT_KEY: vault.example.com",
		"- /src/server/worker (worker/dev) - No secret has an allowed destination yet.",
		"through `doppler-agent proxy run -- <command>`",
		"without it gets your secrets, not the folder's",
	} {
		if !strings.Contains(n, want) {
			t.Errorf("notes should contain %q\n%s", want, n)
		}
	}
	if strings.Index(n, "## Folders") < strings.Index(n, "STRIPE_KEY: api.stripe.com") || strings.Index(n, "## Folders") > strings.Index(n, "## When a request is refused") {
		t.Error("the folders should come after the bindings and before refusals")
	}
	if n := notesText(notesFixture()); strings.Contains(n, "Folders") || strings.Contains(n, "{{") {
		t.Errorf("with no folders, the notes should have no folders section:\n%s", n)
	}
}
