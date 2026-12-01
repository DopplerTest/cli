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
	"errors"
	"fmt"

	"github.com/DopplerHQ/cli/pkg/printer"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

var proxyUseCmd = &cobra.Command{
	Use:   "use <config>",
	Short: "Point the global link at another config",
	Long: `Point the global link, or the link named by --link, at another config added to
the proxy. The config is a config ID or <project>/<config>. The link keeps its ID
and token, so an agent that is already running keeps its placeholders, and a
running proxy serves the new config's values without a restart.`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		linkID, _ := cmd.Flags().GetString("link")
		var state *proxy.ProxyState
		var entry proxy.ConfigEntry
		err := proxy.WithWriteLock(func() error {
			var err error
			if state, err = proxy.LoadState(); err != nil {
				return err
			}
			found, err := state.ResolveConfig(args[0])
			if errors.Is(err, proxy.ErrConfigNotAdded) {
				return fmt.Errorf("%s has not been added to the proxy. Run: %s proxy configs add", args[0], hintProgram(cmd))
			}
			if err != nil {
				return err
			}
			entry = *found
			if linkID == "" {
				linkID = state.GlobalLink
			}
			if linkID == "" {
				return fmt.Errorf("no config has been added. Run: %s proxy configs add -p <project> -c <config>", hintProgram(cmd))
			}
			link, ok := state.FindLink(linkID)
			if !ok {
				return fmt.Errorf("there is no link %s", linkID)
			}
			link.Config = entry.ID
			return proxy.SaveState(state)
		})
		if err != nil {
			utils.HandleError(err)
		}
		if _, _, err := proxy.LoadPolicyFile(proxy.ConfigPolicyPath(entry.ID)); err != nil {
			// A config another link uses is already served, and keeps its last rules.
			served := "with no config"
			if len(state.LinksFor(entry.ID)) > 1 {
				served = "with the rules it last loaded for " + entry.Label() + ", or with no config if it has none,"
			}
			utils.LogWarning(fmt.Sprintf("The policy file of %s does not load, so a running proxy serves this link %s until it does: %v", entry.Label(), served, err))
		}
		if utils.OutputJSON {
			printer.JSON(proxyConfigViewOf(state, entry))
			return
		}
		utils.Print(fmt.Sprintf("Link %s now uses %s", linkID, entry.Label()))
	},
}

func init() {
	proxyUseCmd.Flags().String("link", "", "the link to change (default the global link)")
	proxyCmd.AddCommand(proxyUseCmd)
}
