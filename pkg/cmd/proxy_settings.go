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
	"strings"

	"github.com/DopplerHQ/cli/pkg/printer"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

// proxySettingsView is what settings get and settings set print. The app reads it.
type proxySettingsView struct {
	ListenAddress    string   `json:"listen_address"`
	DefaultUnbound   string   `json:"default_unbound"`
	Passthrough      []string `json:"passthrough"`
	ProtocolUpgrades string   `json:"protocol_upgrades"`
}

func printProxySettings() {
	state, err := proxy.LoadState()
	if err != nil {
		utils.HandleError(err)
	}
	view := proxySettingsView{
		ListenAddress:    state.ListenAddress,
		DefaultUnbound:   state.DefaultUnbound,
		Passthrough:      state.Passthrough,
		ProtocolUpgrades: state.ProtocolUpgrades,
	}
	if view.DefaultUnbound == "" {
		view.DefaultUnbound = "deny"
	}
	if view.ProtocolUpgrades == "" {
		view.ProtocolUpgrades = "refuse"
	}
	if view.Passthrough == nil {
		view.Passthrough = []string{}
	}
	if utils.OutputJSON {
		printer.JSON(view)
		return
	}
	fmt.Printf("listen_address    %s\n", view.ListenAddress)
	fmt.Printf("default_unbound   %s\n", view.DefaultUnbound)
	fmt.Printf("passthrough       %s\n", strings.Join(view.Passthrough, ", "))
	fmt.Printf("protocol_upgrades %s\n", view.ProtocolUpgrades)
}

var proxySettingsCmd = &cobra.Command{
	Use:   "settings",
	Short: "Read or change the proxy's settings in proxy.yaml",
	Args:  cobra.NoArgs,
}

var proxySettingsGetCmd = &cobra.Command{
	Use:   "get",
	Short: "Print the proxy's settings",
	Args:  cobra.NoArgs,
	Run:   func(cmd *cobra.Command, args []string) { printProxySettings() },
}

var proxySettingsSetCmd = &cobra.Command{
	Use:   "set <key> <value>",
	Short: "Change one of the proxy's settings",
	Long: `Change one setting in proxy.yaml and keep everything else in the file.

Keys:
  listen_address   host:port. A running proxy takes it when it restarts.
  default_unbound  deny or trust-first-use. Copied into the policy of each config added from now on.
  passthrough      a comma-separated list of hosts to tunnel without interception. It replaces the list.`,
	Example: `doppler proxy settings set passthrough api.anthropic.com,claude.ai`,
	Args:    cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		if err := proxy.SetStateSetting(args[0], args[1]); err != nil {
			utils.HandleError(err)
		}
		printProxySettings()
	},
}

func init() {
	proxySettingsCmd.AddCommand(proxySettingsGetCmd)
	proxySettingsCmd.AddCommand(proxySettingsSetCmd)
	proxyCmd.AddCommand(proxySettingsCmd)
}
