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
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/mattn/go-isatty"
)

// securityTool runs the security tool of macOS. Adding a trusted certificate puts a
// prompt of macOS on screen, and with nobody to answer it the tool would wait for good,
// so it gets half a minute. It is a variable so that the tests of this package put a
// stand-in here and never reach a real keychain.
var securityTool = func(args ...string) ([]byte, error) {
	return utils.CommandOutput(append([]string{"/usr/bin/security"}, args...), 30*time.Second)
}

func loginKeychain() proxy.Keychain {
	return proxy.Keychain{GOOS: runtime.GOOS, Security: securityTool}
}

// trustProxyCA has macOS trust the proxy's CA, for the tools that read no certificate
// variable there. The command runs whether or not that worked.
func trustProxyCA(caPath string, disabled bool) {
	added, err := loginKeychain().TrustCA(caPath, proxy.CATrust{
		OnTerminal: isatty.IsTerminal(os.Stdin.Fd()),
		Disabled:   disabled,
		Announce: func() {
			utils.Log("Adding the proxy's CA to your login keychain, so that tools which read the system trust store (gh, go, terraform) accept the proxy's certificates. macOS will ask you to allow it. Use --no-ca-trust to skip this step.")
		},
	})
	if err != nil {
		utils.LogWarning(fmt.Sprintf("The proxy's CA was not added to your login keychain (%v). The command still runs, and tools that read the system trust store may report a certificate error. Use --no-ca-trust to skip this step.", err))
	}
	if added {
		utils.Log("Added the proxy's CA to your login keychain. It stays trusted after this run.")
	}
}
