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
	"path/filepath"
	"slices"
	"strings"

	"github.com/DopplerHQ/cli/pkg/http"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

// proxyRunMarkEnv marks the environment proxy run gives a command, and the one proxy
// env prints, with the ID of the link it is for. A tool started that way runs as the
// user, so it could run this CLI to go around the proxy. Under the mark the CLI refuses
// to: it sends no Doppler token but the environment's DOPPLER_TOKEN, so not the user's
// saved login, and it refuses the commands that change the proxy, move the tool to
// another link, or read or change the user's login.
//
// The mark is an environment variable, and a tool can remove it. It stops a tool that
// reaches for the CLI after the proxy refuses a request. It is not a boundary: nothing
// on the user's machine stops a tool from doing what the user can do. The app drops
// every DOPPLER_ variable from the environment it runs the CLI with, so the app is
// never refused.
const proxyRunMarkEnv = "DOPPLER_PROXY_LINK"

// proxyRunStartDirEnv and proxyRunStartLinkEnv hold the folder the outermost proxy run
// started in and the link it got. Inside the run, a command run in a linked folder under
// that start folder gets that folder's link, and a command run anywhere else gets the
// start link, see runFolderLink.
const (
	proxyRunStartDirEnv  = "DOPPLER_PROXY_START_DIR"
	proxyRunStartLinkEnv = "DOPPLER_PROXY_START_LINK"
)

// proxyCommandsInsideRun are the proxy commands that only read the proxy's own files,
// which the CLI still runs inside a proxy run. proxy env, proxy run and proxy notes
// serve the run's own links only, see findProxyLink. Every other proxy command is
// refused, so a new one is refused until it is added here. proxy configs names reads
// Doppler with the config's own token, so it is refused too.
var proxyCommandsInsideRun = []string{"configs list", "env", "events", "links", "notes", "policy get", "run", "settings get", "status"}

// loginCommandsRefusedInsideRun, with their subcommands such as login revoke and
// configure get, read or change the login and setup saved for the user's own terminal.
var loginCommandsRefusedInsideRun = []string{"configure", "login", "logout", "setup"}

// proxyRunLink is the ID of the link of the proxy run this CLI runs inside, or "". The
// mark is read even with --no-read-env.
func proxyRunLink() string {
	return os.Getenv(proxyRunMarkEnv)
}

// runFolderLink is the link proxy env, proxy run and proxy notes serve inside a run
// when no flag names one: the link of the deepest linked folder that holds the current
// directory, when that folder is under the run's start folder, or else the run's start
// link. It returns false for a run that has no start folder.
func runFolderLink(state *proxy.ProxyState) (*proxy.LinkEntry, bool) {
	startDir, startLink := os.Getenv(proxyRunStartDirEnv), os.Getenv(proxyRunStartLinkEnv)
	if startDir == "" || startLink == "" {
		return nil, false
	}
	if dir, err := resolvedDirectory(""); err == nil {
		if link, ok := state.LinkFor(dir); ok && underStartDir(startDir, link.Dir) {
			return link, true
		}
	}
	link, ok := state.FindLink(startLink)
	if !ok {
		utils.HandleError(fmt.Errorf("there is no link %s", startLink))
	}
	return link, true
}

// runFolders are the links of the folders under the start folder of the run, or of the
// current directory outside a run, in folder order.
func runFolders(state *proxy.ProxyState) []proxy.LinkEntry {
	startDir := os.Getenv(proxyRunStartDirEnv)
	if proxyRunLink() == "" {
		startDir, _ = resolvedDirectory("")
	}
	var folders []proxy.LinkEntry
	if startDir == "" {
		return folders
	}
	for _, link := range state.Links {
		if underStartDir(startDir, link.Dir) {
			folders = append(folders, link)
		}
	}
	slices.SortFunc(folders, func(a, b proxy.LinkEntry) int { return strings.Compare(a.Dir, b.Dir) })
	return folders
}

// underStartDir reports whether dir is a folder inside startDir and not startDir itself,
// whose link is the run's start link or the one a flag chose.
func underStartDir(startDir, dir string) bool {
	return dir != "" && filepath.Clean(dir) != filepath.Clean(startDir) && proxy.DirHolds(startDir, dir)
}

// refuseInsideProxyRun stops cmd when this CLI runs inside a proxy run and cmd is one
// it refuses there. Otherwise it makes every request to Doppler refuse a token other
// than the environment's DOPPLER_TOKEN, since a command that falls back to the saved
// login, or is given another token, would send the user's own credentials.
func refuseInsideProxyRun(cmd *cobra.Command) {
	if proxyRunLink() == "" {
		return
	}
	path := strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()+" ")
	proxyCommand, isProxy := strings.CutPrefix(path, "proxy ")
	changesLogin := slices.ContainsFunc(loginCommandsRefusedInsideRun, func(login string) bool {
		return path == login || strings.HasPrefix(path, login+" ")
	})
	if (isProxy && !slices.Contains(proxyCommandsInsideRun, proxyCommand)) || changesLogin {
		utils.HandleError(notInsideProxyRun(hintCommand(cmd)))
	}
	if noReadEnv, _ := cmd.Flags().GetBool("no-read-env"); noReadEnv {
		utils.HandleError(onlyTheEnvironmentsToken(cmd))
	}
	given := os.Getenv("DOPPLER_TOKEN")
	http.CheckToken = func(token string) error {
		if given != "" && token == given {
			return nil
		}
		return onlyTheEnvironmentsToken(cmd)
	}
}

// notInsideProxyRun is the refusal of command, as the user would run it. A person whose
// shell was set up with proxy env gets it too, so it says where the command does run.
func notInsideProxyRun(command string) error {
	return fmt.Errorf("`%s` is not available inside a proxy run. Run it in your own terminal, one that was not set up with proxy env, or use the Doppler Agent Proxy app", command)
}

func onlyTheEnvironmentsToken(cmd *cobra.Command) error {
	return fmt.Errorf("Inside a proxy run, the CLI sends no Doppler token but the DOPPLER_TOKEN of its environment. Run `%s` in your own terminal, one that was not set up with proxy env", hintCommand(cmd))
}

// hintCommand is how a hint names cmd for the user to run, see hintProgram.
func hintCommand(cmd *cobra.Command) string {
	return hintProgram(cmd) + strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name())
}
