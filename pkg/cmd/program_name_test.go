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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A build with another program name uses it wherever the CLI names a command to run:
// the usage lines, the help and examples, the completion scripts and the hints. Where
// "doppler" is the product or the folder, it stays.
func TestProgramNameNamesEveryCommandToRun(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	if err := os.Symlink(self, filepath.Join(bin, "doppler-agent")); err != nil {
		t.Fatal(err)
	}
	env := []string{programNameEnv + "=doppler-agent", "PATH=" + bin}
	home := t.TempDir()
	run := func(args ...string) cliRun {
		t.Helper()
		return runCLIIn(t, home, home, env, args...)
	}

	for _, tc := range []struct {
		args        []string
		want, never []string
	}{
		{[]string{"--help"}, []string{"  doppler-agent [command]", "doppler token"}, []string{"  doppler [command]"}},
		{[]string{"run", "--help"}, []string{"run `doppler-agent configure debug`", "\ndoppler-agent run -- YOUR_COMMAND", "see 'doppler-agent secrets substitute'"}, []string{"doppler run", "doppler configure"}},
		{[]string{"secrets", "set", "--help"}, []string{"$ doppler-agent secrets set CERT", "| doppler-agent secrets set CERT"}, []string{"doppler secrets"}},
		{[]string{"proxy", "run", "--help"}, []string{"Usage:\n  doppler-agent proxy run -- <command>", "doppler-agent proxy run -- claude"}, []string{"doppler proxy"}},
		{[]string{"proxy", "notes", "--help"}, []string{"its doppler-agent setup scope"}, []string{"doppler setup"}},
		{[]string{"proxy", "start", "--help"}, []string{"~/.doppler/proxy/proxy.log"}, nil},
		{[]string{"completion", "zsh"}, []string{"#compdef doppler-agent"}, []string{"#compdef doppler\n"}},
		{[]string{"completion", "bash"}, []string{"__start_doppler-agent doppler-agent"}, nil},
	} {
		got := run(tc.args...)
		if got.code != 0 {
			t.Fatalf("%v: exit %d, stderr %q", tc.args, got.code, got.stderr)
		}
		for _, want := range tc.want {
			if !strings.Contains(got.stdout, want) {
				t.Errorf("%v: output does not contain %q:\n%s", tc.args, want, got.stdout)
			}
		}
		for _, never := range tc.never {
			if strings.Contains(got.stdout, never) {
				t.Errorf("%v: output still contains %q", tc.args, never)
			}
		}
	}

	// With no project or config selected, adding a config stops with a hint to run setup.
	hint := run("proxy", "configs", "add", "--token", "dp.ct.test")
	if want := "Run `doppler-agent setup`"; hint.code != 1 || !strings.Contains(hint.stderr, want) {
		t.Errorf("exit %d, stderr %q, want exit 1 and the hint %q", hint.code, hint.stderr, want)
	}
}

// A build that sets no program name is the doppler of the upstream CLI.
func TestProgramNameDefaultsToDoppler(t *testing.T) {
	got := runCLI(t, t.TempDir(), "run", "--help")
	for _, want := range []string{"Usage:\n  doppler run [command]", "run `doppler configure debug`", "\ndoppler run -- YOUR_COMMAND"} {
		if !strings.Contains(got.stdout, want) {
			t.Errorf("output does not contain %q:\n%s", want, got.stdout)
		}
	}
}
