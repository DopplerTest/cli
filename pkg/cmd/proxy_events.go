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
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

var proxyEventsCmd = &cobra.Command{
	Use:   "events",
	Short: "Print the proxy's events as JSON lines",
	Long: `Print the events of the current run of the proxy, one JSON object per line: the
running proxy's run, or else the last run in events.jsonl. With --follow it then
prints each new event, of any run, until it is stopped. Only whole lines are
printed, and a line that is not an event is dropped, so a reader never parses
events.jsonl itself.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		follow, _ := cmd.Flags().GetBool("follow")
		run := proxy.LastRun()
		if info, running, err := proxy.ReadLock(); err == nil && running && info.Run != "" {
			run = info.Run
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if run == "" && !follow {
			return
		}
		if err := proxy.StreamEvents(ctx, run, follow, os.Stdout, configCheckInterval); err != nil {
			utils.HandleError(err, "unable to read the proxy's events")
		}
	},
}

func init() {
	proxyEventsCmd.Flags().Bool("follow", false, "keep printing new events until stopped")
	proxyCmd.AddCommand(proxyEventsCmd)
}
