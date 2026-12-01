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

package models

import "testing"

func TestParseConfigInfoReadsTheSlug(t *testing.T) {
	info := ParseConfigInfo(map[string]interface{}{"name": "dev", "slug": "7f1c2a9e-3b4d-4c5e-8f60-112233445566"})
	if info.Slug != "7f1c2a9e-3b4d-4c5e-8f60-112233445566" {
		t.Fatalf("Slug = %q", info.Slug)
	}
}
