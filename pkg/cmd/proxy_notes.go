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

	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

var proxyNotesCmd = &cobra.Command{
	Use:   "notes",
	Short: "Print what an agent needs to know about the proxy",
	Long: `Print what an agent needs to know about placeholders and refused requests, with
the hosts each secret of the global link's config may reach. Give it to an agent as
instructions. Nothing is added to an agent's command for you.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		policy := &proxy.ProxyConfig{}
		if entry, ok := proxy.GlobalConfig(state); ok {
			loaded, _, err := proxy.LoadPolicyFile(proxy.ConfigPolicyPath(entry.ID))
			if err != nil {
				utils.LogWarning(fmt.Sprintf("The policy file of %s does not load, so these notes list no binding: %v", entry.Label(), err))
			} else {
				policy = loaded
			}
		}
		fmt.Print(proxy.RenderAgentNotes(policy))
	},
}

func init() {
	proxyCmd.AddCommand(proxyNotesCmd)
}
