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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DopplerHQ/cli/pkg/version"
	"github.com/zalando/go-keyring"
)

// runCLIEnv tells this test binary to run as the CLI, so a test can start it by a path
// or a name of its choosing.
const runCLIEnv = "DOPPLER_TEST_RUN_CLI"

// programNameEnv gives the CLI a test starts the program name a build would set.
const programNameEnv = "DOPPLER_TEST_PROGRAM_NAME"

func TestMain(m *testing.M) {
	// A token saved under a temporary home would go to the macOS keychain, which
	// raises a dialog. The tests and the CLI they start use an in-memory keyring.
	keyring.MockInit()
	if os.Getenv(runCLIEnv) == "" {
		os.Exit(m.Run())
	}
	if name := os.Getenv(programNameEnv); name != "" {
		version.ProgramName = name
	}
	Execute()
	os.Exit(0)
}

// The hint names the CLI by its bare name only when that name on the PATH is this CLI.
// Otherwise it names the path the CLI was started from, so the command runs this copy.
func TestHintProgramNamesTheCLITheWayItCanBeRun(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	link := func(target string, elem ...string) string {
		path := filepath.Join(append([]string{dir}, elem...)...)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
		return path
	}
	onPath := link(self, "bin", "doppler")
	inApp := link(self, "Doppler Agent Proxy.app", "Contents", "MacOS", "doppler")
	withQuote := link(self, "it's", "doppler")
	// The desktop app keeps a link like this one pointed at the copy inside it.
	appLink := link(inApp, "home", ".doppler", "bin", "doppler")
	other := filepath.Join(dir, "other", "doppler")
	empty := filepath.Join(dir, "empty")
	for _, d := range []string{filepath.Dir(other), empty} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(other, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		path    string // the file that runs
		argv0   string // the name it is started by
		pathDir string // the one directory on the PATH
		workDir string
		want    string
	}{
		{"started by its name from the PATH", onPath, "doppler", filepath.Dir(onPath), dir, "doppler"},
		{"started by its path while a link on the PATH leads to it", inApp, inApp, filepath.Dir(appLink), dir, "doppler"},
		{"not on the PATH", self, self, empty, dir, self},
		{"started by a relative path", onPath, "./doppler", empty, filepath.Dir(onPath), onPath},
		{"a path with a space", inApp, inApp, empty, dir, "'" + inApp + "'"},
		{"a path with a quote", withQuote, withQuote, empty, dir, "'" + dir + `/it'\''s/doppler'`},
		{"started through a link", appLink, appLink, empty, dir, appLink},
		{"another program of the same name on the PATH", self, self, filepath.Dir(other), dir, self},
		{"a name that is a link to the file that runs", inApp, appLink, empty, dir, appLink},
		{"a name that leads to no file", self, "doppler", empty, dir, self},
		{"a name that leads to another program", self, "doppler", filepath.Dir(other), dir, self},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// With no project or config selected, proxy start stops with a hint to run setup.
			home := t.TempDir()
			child := exec.Command(tc.path, "proxy", "configs", "add", "--token", "dp.ct.test", "--config-dir", filepath.Join(home, ".doppler"))
			child.Args[0] = tc.argv0
			child.Dir = tc.workDir
			child.Env = append(slices.DeleteFunc(os.Environ(), func(entry string) bool {
				return strings.HasPrefix(entry, "DOPPLER_")
			}), runCLIEnv+"=1", "HOME="+home, "PATH="+tc.pathDir, "PWD="+tc.workDir)
			output, err := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() != 1 {
				t.Fatalf("err = %v, output = %q, want exit 1", err, output)
			}
			if hint := "Run `" + tc.want + " setup`"; !strings.Contains(string(output), hint) {
				t.Errorf("output = %q, want the hint %q", output, hint)
			}
		})
	}
}

// A word is left unquoted only where sh, bash and zsh all read it as it is.
func TestShellWordQuotesAWordZshExpands(t *testing.T) {
	for word, want := range map[string]string{
		"web/dev":     "web/dev",
		"a=b":         "a=b",
		"=ls":         "'=ls'",
		"it's":        `'it'\''s'`,
		"$(echo ran)": "'$(echo ran)'",
		"two words":   "'two words'",
	} {
		if got := shellWord(word); got != want {
			t.Errorf("shellWord(%q) = %s, want %s", word, got, want)
		}
	}
}
