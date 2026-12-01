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
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

var proxyPolicyCmd = &cobra.Command{
	Use:   "policy",
	Short: "Read or change a config's policy",
	Args:  cobra.NoArgs,
}

var proxyPolicyGetCmd = &cobra.Command{
	Use:   "get <config>",
	Short: "Print a config's policy",
	Args:  cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		printProxyPolicy(*addedConfig(cmd, state, args[0]))
	},
}

var proxyPolicySetCmd = &cobra.Command{
	Use:   "set <config> <key> <value>",
	Short: "Change one value of a config's policy",
	Long: `Change one value of a config's policy file and keep everything else in it.

Keys:
  unbound           deny or trust-first-use, for a secret with no rule.
  pass_by_value     a comma-separated list of secrets handed to the agent as real values. It replaces the list.
  method.<SECRET>   a JSON object with kind, token_url, client_id, scopes, service, region and access_key_id. An empty value removes the method.`,
	Example: `doppler proxy policy set web/dev unbound trust-first-use
doppler proxy policy set web/dev method.AWS_SECRET_ACCESS_KEY '{"kind":"aws_sigv4","region":"us-east-1","access_key_id":"AWS_ACCESS_KEY_ID"}'`,
	Args: cobra.ExactArgs(3),
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := addedConfig(cmd, state, args[0])
		if err := proxy.SetPolicyValue(entry.ID, args[1], args[2]); err != nil {
			utils.HandleError(err)
		}
		printProxyPolicy(*entry)
	},
}

func init() {
	proxyPolicyCmd.AddCommand(proxyPolicyGetCmd)
	proxyPolicyCmd.AddCommand(proxyPolicySetCmd)
	proxyCmd.AddCommand(proxyPolicyCmd)
}
