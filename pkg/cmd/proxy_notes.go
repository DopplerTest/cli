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
the hosts each secret of the link's config may reach. The link is the one proxy env
and proxy run use: the one --link names, the global link with --global, or else the
link for the directory: the config its doppler setup scope names, which gets a link
and is added first when needed, or the global link. The notes also list the linked
directories under the current one, or inside a proxy run under the directory it was
started in, each with its config and the hosts each of its secrets may reach. Give
it to an agent as instructions. Nothing is added to an agent's command for you.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		policy := &proxy.ProxyConfig{}
		state, link, entry := findProxyLink(cmd)
		if link != nil {
			loaded, _, err := proxy.LoadPolicyFile(proxy.ConfigPolicyPath(entry.ID))
			if err != nil {
				utils.LogWarning(fmt.Sprintf("The policy file of %s does not load, so these notes list no binding: %v", entry.Label(), err))
			} else {
				policy = loaded
			}
		}
		var folders []proxy.NotesFolder
		if state != nil {
			for _, folder := range runFolders(state) {
				entry, ok := state.FindConfig(folder.Config)
				if !ok {
					continue
				}
				folderPolicy, _, err := proxy.LoadPolicyFile(proxy.ConfigPolicyPath(entry.ID))
				if err != nil {
					utils.LogWarning(fmt.Sprintf("The policy file of %s does not load, so these notes list no binding for %s: %v", entry.Label(), folder.Dir, err))
					folderPolicy = &proxy.ProxyConfig{}
				}
				folders = append(folders, proxy.NotesFolder{Dir: folder.Dir, Label: entry.Label(), Policy: folderPolicy})
			}
		}
		fmt.Print(proxy.RenderAgentNotes(policy, state != nil && state.ProtocolUpgrades == "tunnel", folders, hintProgram(cmd)))
	},
}

func init() {
	addProxyLinkFlags(proxyNotesCmd)
	proxyCmd.AddCommand(proxyNotesCmd)
}
