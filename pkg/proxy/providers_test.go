/*
Copyright © 2026 Doppler <support@doppler.com>

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

package proxy

import (
	"reflect"
	"slices"
	"testing"
)

func TestProviderHostsByProgram(t *testing.T) {
	if got := ProviderHosts([]string{"claude", "--verbose"}); !reflect.DeepEqual(got, []string{"api.anthropic.com", "console.anthropic.com", "claude.ai", "claude.com"}) {
		t.Fatalf("claude: %v", got)
	}
	if got := ProviderHosts([]string{"/usr/local/bin/codex"}); len(got) == 0 || got[0] != "api.openai.com" {
		t.Fatalf("codex should resolve by basename to OpenAI hosts, got %v", got)
	}
	if got := ProviderHosts([]string{"gemini"}); len(got) == 0 || !slices.Contains(got, "generativelanguage.googleapis.com") {
		t.Fatalf("gemini: %v", got)
	}
	// Anything the app does not know gets no provider hosts: the user adds them.
	for _, cmd := range [][]string{{"bash"}, {"python", "agent.py"}, nil} {
		if got := ProviderHosts(cmd); len(got) != 0 {
			t.Errorf("%v: expected no hosts, got %v", cmd, got)
		}
	}
}

func TestNewStatePassesClaudesHostsThrough(t *testing.T) {
	if got := NewState().Passthrough; !reflect.DeepEqual(got, ProviderHosts([]string{"claude"})) {
		t.Fatalf("default passthrough = %v", got)
	}
}
