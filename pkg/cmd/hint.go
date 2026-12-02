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
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/spf13/cobra"
)

// hintProgram is how a hint names this CLI in a command for the user to run. It is the
// bare program name when that name on the PATH is this executable. Otherwise it is the
// path the CLI was started with, made absolute and quoted for a shell, since the bare
// name would run another copy or nothing at all. A symlink in that path is kept, so a
// copy started through a stable link is named by the link. When argv[0] does not lead
// to this executable, the hint falls back to the path os.Executable reports, which has
// its symlinks resolved on Linux.
func hintProgram(cmd *cobra.Command) string {
	name := cmd.Root().Name()
	self, err := os.Executable()
	if err != nil {
		return name
	}
	if onPath, err := exec.LookPath(name); err == nil && sameFile(onPath, self) {
		return name
	}
	// LookPath checks a path as it is and looks a bare name up on the PATH. The process
	// that started the CLI chose argv[0], so it may not name this executable.
	started, err := exec.LookPath(os.Args[0])
	if err == nil {
		started, err = filepath.Abs(started)
	}
	if err != nil || !sameFile(started, self) {
		started = self
	}
	return shellWord(started)
}

// sameFile reports whether the two paths lead to one file, with symlinks followed.
func sameFile(a, b string) bool {
	infoA, errA := os.Stat(a)
	infoB, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(infoA, infoB)
}

// shellLiteral matches a word that a POSIX shell reads as it is. A word that starts
// with = is left out, since zsh reads =name as the path of the command name.
var shellLiteral = regexp.MustCompile(`^[A-Za-z0-9@%+:,./_-][A-Za-z0-9@%+=:,./_-]*$`)

// shellWord returns s as one word for a POSIX shell: as it is when the shell reads it
// that way, and in single quotes otherwise.
func shellWord(s string) string {
	if shellLiteral.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
