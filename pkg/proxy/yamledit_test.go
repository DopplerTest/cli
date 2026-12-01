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
	"os"
	"strings"
	"testing"
)

func TestSetStateSettingKeepsTheRestOfTheFile(t *testing.T) {
	useTempHome(t)
	original := "# my proxy\nversion: 1\nlisten_address: 127.0.0.1:14322 # local only\npassthrough:\n  - api.anthropic.com\nprotocol_upgrades: tunnel\n"
	if err := WriteFileAtomic(StatePath(), []byte(original)); err != nil {
		t.Fatal(err)
	}
	for _, kv := range [][2]string{{"default_unbound", "trust-first-use"}, {"passthrough", "api.anthropic.com, claude.ai"}, {"listen_address", "127.0.0.1:15000"}} {
		if err := SetStateSetting(kv[0], kv[1]); err != nil {
			t.Fatalf("SetStateSetting(%s): %v", kv[0], err)
		}
	}
	data, _ := os.ReadFile(StatePath())
	for _, want := range []string{"# my proxy", "# local only", "protocol_upgrades: tunnel", "listen_address: 127.0.0.1:15000"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("proxy.yaml lost %q:\n%s", want, data)
		}
	}
	s, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if s.DefaultUnbound != "trust-first-use" || strings.Join(s.Passthrough, ",") != "api.anthropic.com,claude.ai" {
		t.Fatalf("state = %+v", s)
	}
	if info, _ := os.Stat(StatePath()); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", info.Mode().Perm())
	}
}

func TestSetStateSettingRefusesWhatItCannotRead(t *testing.T) {
	useTempHome(t)
	for _, kv := range [][2]string{
		{"default_unbound", "allow"}, {"listen_address", "14322"}, {"listen_address", "127.0.0.1:abc"},
		{"listen_address", "127.0.0.1:99999"}, {"passthrough", "https://claude.ai"}, {"global_link", "lnk_00000000"},
	} {
		if err := SetStateSetting(kv[0], kv[1]); err == nil {
			t.Errorf("SetStateSetting(%s, %s) succeeded", kv[0], kv[1])
		}
	}
}
