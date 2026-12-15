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
	"os"
	"os/exec"
	"syscall"

	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	agentproxy "github.com/DopplerTest/agent-proxy"
	"github.com/spf13/cobra"
)

var proxyRunCmd = &cobra.Command{
	Use:   "run -- <command> [args]",
	Short: "Run a command through the proxy",
	Long: `Run a command with the environment proxy env prints: the proxy address with the
link's token, the CA files, and the link's placeholders. Your own DOPPLER_TOKEN is
never passed on. In its place the command gets a placeholder for the config's
read-only service token, which the proxy exchanges only toward the Doppler API, or
the config's own secret named DOPPLER_TOKEN when it has one. DOPPLER_PROXY_LINK names
the link. Inside the command, the CLI sends no Doppler token but that DOPPLER_TOKEN,
and refuses the commands that change the proxy, the link or the login. Inside the
command, proxy run in a linked directory under the directory it was started in gives
its command that directory's link, and anywhere else the link it was started with,
see proxy notes. On macOS,
when run from a terminal, the proxy's CA is added to the login keychain on the first
run unless --no-ca-trust is given.`,
	Example: "doppler proxy run -- claude",
	Args:    cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		run := prepareProxyRun(cmd)
		env := run.environ(os.Environ())
		noCATrust, _ := cmd.Flags().GetBool("no-ca-trust")
		trustProxyCA(agentproxy.CACertPath(proxy.Root()), noCATrust)

		child, err := utils.RunCommandAsJob(args, env, os.Stdin, os.Stdout, os.Stderr)
		if errors.Is(err, syscall.E2BIG) {
			utils.HandleError(err, fmt.Sprintf("The placeholders of %s do not fit in the command's environment. Use a config with fewer secrets", run.entry.Label()))
		}
		if err != nil {
			utils.HandleError(err, "unable to start the command")
		}
		os.Exit(exitCodeOf(child.Wait()))
	},
}

// exitCodeOf is the exit code a shell would report for a command that ended with err.
func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exit.ExitCode()
	}
	return 1
}

func init() {
	addProxyLinkFlags(proxyRunCmd)
	proxyRunCmd.Flags().Bool("no-ca-trust", false, "do not add the proxy's CA to the macOS login keychain")
	proxyCmd.AddCommand(proxyRunCmd)
}
