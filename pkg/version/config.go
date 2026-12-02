/*
Copyright © 2019 Doppler <support@doppler.com>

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
package version

import "strconv"

// PerformVersionCheck whether to check for new versions of the Doppler CLI
var PerformVersionCheck = true

// SelfUpdate is false in a build that something else keeps up to date, such as the copy
// of the CLI inside the desktop app. Such a build has no update command and never checks
// for a newer version. Only a value strconv.ParseBool reads as true keeps self-update on,
// so a misspelt value turns it off. Set it at build time:
//
//	-ldflags "-X github.com/DopplerHQ/cli/pkg/version.SelfUpdate=false"
var SelfUpdate = "true"

// ProgramName is the name the CLI is run by, which its help, examples, completion scripts
// and hints use for the command. A build that is installed beside the official CLI sets
// another name, so neither replaces the other on the PATH. The Doppler product, the
// ~/.doppler folder and the DOPPLER_ variables keep their names. Set it at build time:
//
//	-ldflags "-X github.com/DopplerHQ/cli/pkg/version.ProgramName=doppler-agent"
var ProgramName = "doppler"

// CanSelfUpdate reports whether this build may update itself.
func CanSelfUpdate() bool {
	selfUpdate, err := strconv.ParseBool(SelfUpdate)
	return err == nil && selfUpdate
}
