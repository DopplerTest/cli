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
package version

import "testing"

// Only a true value keeps self-update on, so a build flag spelt wrong still turns it off.
func TestCanSelfUpdate(t *testing.T) {
	previous := SelfUpdate
	t.Cleanup(func() { SelfUpdate = previous })
	for value, want := range map[string]bool{"true": true, "TRUE": true, "1": true, "false": false, "False": false, "0": false, "no": false, "flase": false, "": false} {
		SelfUpdate = value
		if got := CanSelfUpdate(); got != want {
			t.Errorf("SelfUpdate=%q: CanSelfUpdate() = %v, want %v", value, got, want)
		}
	}
}
