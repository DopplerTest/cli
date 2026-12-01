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
package controllers

import (
	"testing"

	"github.com/DopplerHQ/cli/pkg/configuration"
	"github.com/DopplerHQ/cli/pkg/version"
)

// A build that something else keeps up to date never checks for a newer version, even
// when it is a release build and nothing else turns the check off.
func TestCheckUpdateSkipsABuildThatCannotSelfUpdate(t *testing.T) {
	previousDir := configuration.UserConfigDir
	configuration.SetConfigDir(t.TempDir())
	previousVersion, previousCheck, previousSelfUpdate := version.ProgramVersion, version.PerformVersionCheck, version.SelfUpdate
	t.Cleanup(func() {
		configuration.SetConfigDir(previousDir)
		version.ProgramVersion, version.PerformVersionCheck, version.SelfUpdate = previousVersion, previousCheck, previousSelfUpdate
	})
	version.ProgramVersion, version.PerformVersionCheck, version.SelfUpdate = "v3.75.0", true, "false"

	if available, check := CheckUpdate("doppler secrets"); available || check.LatestVersion != "" {
		t.Fatalf("CheckUpdate = %v, %+v, want no check at all", available, check)
	}
}
