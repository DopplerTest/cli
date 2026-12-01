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
	"runtime"

	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

var proxyUntrustCmd = &cobra.Command{
	Use:   "untrust",
	Short: "Remove the proxy's CA from the macOS login keychain",
	Long: `Remove every certificate named "` + proxy.ProxyCAName + `" from the macOS login
keychain, with its trust settings. proxy run adds the CA there on its first run.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		if runtime.GOOS != "darwin" {
			utils.Print("The proxy's CA is only added to a keychain on macOS")
			return
		}
		removed, err := loginKeychain().UntrustCA(proxy.ProxyCAName)
		for _, hash := range removed {
			utils.Print(fmt.Sprintf("Removed %s (SHA-256 %s) from your login keychain", proxy.ProxyCAName, hash))
		}
		if err != nil {
			utils.HandleError(err, "unable to remove the proxy's CA from your login keychain")
		}
		if len(removed) == 0 {
			utils.Print(fmt.Sprintf("Your login keychain holds no certificate named %s", proxy.ProxyCAName))
		}
	},
}

func init() {
	proxyCmd.AddCommand(proxyUntrustCmd)
}
