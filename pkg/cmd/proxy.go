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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DopplerHQ/cli/pkg/configuration"
	"github.com/DopplerHQ/cli/pkg/printer"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/DopplerHQ/cli/pkg/version"
	"github.com/spf13/cobra"
)

// proxyBindingsCmd adds a commented binding stub for every secret missing from a
// config's policy file, and removes the stub of one that is gone.
var proxyBindingsCmd = &cobra.Command{
	Use:   "bindings <config>",
	Short: "Sync a config's policy file with its secrets in Doppler",
	Long: `Add a commented binding for every secret of the config that its policy file does
not name yet, and remove the commented binding of a secret that is gone. The config
is a config ID or <project>/<config>.`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry, err := state.ResolveConfig(args[0])
		if errors.Is(err, proxy.ErrConfigNotAdded) {
			utils.HandleError(fmt.Errorf("%s has not been added to the proxy. Run: %s proxy configs add", args[0], hintProgram(cmd)))
		}
		if err != nil {
			utils.HandleError(err)
		}
		policyPath := proxy.ConfigPolicyPath(entry.ID)
		source := proxy.SourceForConfig(*entry, configuration.LocalConfig(cmd))
		added, removed, err := proxy.SyncBindingStubs(context.Background(), *entry, source)
		if err != nil {
			utils.HandleError(err, "unable to sync the binding stubs")
		}
		if len(added) == 0 && len(removed) == 0 {
			utils.Log(fmt.Sprintf("Already in step with %s: %s", entry.Label(), policyPath))
			return
		}
		if len(added) > 0 {
			utils.Log(fmt.Sprintf("Added: %s", strings.Join(added, ", ")))
		}
		if len(removed) > 0 {
			utils.Log(fmt.Sprintf("Removed: %s", strings.Join(removed, ", ")))
		}
		utils.Log(fmt.Sprintf("Set a host for each in %s. A running proxy applies the change.", policyPath))
	},
}

var proxyCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Run a credential-injecting proxy for AI agents (experimental)",
	Args:  cobra.NoArgs,
}

var proxyStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start the proxy",
	Long: `Start the one proxy. It serves every link, each with the config it uses, and
takes a change to the links or to a config's policy while it runs.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		lock, err := proxy.AcquireLock()
		var running *proxy.AlreadyRunningError
		if errors.As(err, &running) {
			utils.HandleError(fmt.Errorf("%s. Stop it first: %s proxy stop", running.Error(), hintProgram(cmd)))
		}
		if err != nil {
			utils.HandleError(err, "unable to take the proxy lock")
		}
		defer lock.Release()

		state, err := ensureProxyState()
		if err != nil {
			utils.HandleError(err, "unable to load the proxy state")
		}
		maskKey, err := proxy.LoadOrMintMaskKey()
		if err != nil {
			utils.HandleError(err)
		}

		address := state.ListenAddress
		if cmd.Flags().Changed("address") {
			address, _ = cmd.Flags().GetString("address")
		}
		// Record this run before anything that can take a while, so stop and status
		// never read an earlier run's PID.
		run, err := newRunID()
		if err != nil {
			utils.HandleError(err)
		}
		if err := lock.Write(proxy.LockInfo{
			PID:           os.Getpid(),
			ListenAddress: address,
			Version:       version.ProgramVersion,
			StartedAt:     time.Now().UTC().Format(time.RFC3339),
			Run:           run,
		}); err != nil {
			utils.HandleError(err, "unable to write the proxy lock")
		}

		logPath, _ := cmd.Flags().GetString("log-file")
		if logPath == "" {
			logPath = proxy.LogPath()
		}
		logFile, err := proxy.OpenProxyLog(logPath)
		if err != nil {
			utils.HandleError(err, "unable to open proxy log file")
		}
		defer logFile.Close()
		logOut := io.MultiWriter(os.Stderr, logFile)
		logger := log.New(logOut, "", log.LstdFlags)

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		flagPassthrough, _ := cmd.Flags().GetStringSlice("passthrough")
		upstreamProxy, _ := cmd.Flags().GetString("upstream-proxy")
		allowPrivateEgress, _ := cmd.Flags().GetBool("allow-private-egress")
		builder := &proxy.PolicyBuilder{
			Base:             configuration.LocalConfig(cmd),
			ExtraPassthrough: flagPassthrough,
			Logf:             logger.Printf,
		}

		// Take the watcher's baseline before the first load, so a change saved while
		// the proxy starts is not missed.
		watcher := proxy.NewFilesWatcher(proxy.ServedFiles)

		// Each config's names are listed at the same time, so a slow API delays the start
		// by one listing, not one for each config.
		var syncs sync.WaitGroup
		for _, entry := range proxy.ServedConfigs(state) {
			syncs.Add(1)
			go func() {
				defer syncs.Done()
				added, removed, err := builder.SyncStubs(ctx, entry)
				if err != nil {
					logger.Printf("agent-proxy: unable to list the secrets of %s: %v", entry.Label(), err)
				}
				if len(added) > 0 {
					logger.Printf("agent-proxy: added binding stubs for %s: %s", entry.Label(), strings.Join(added, ", "))
				}
				if len(removed) > 0 {
					logger.Printf("agent-proxy: removed stale binding stubs for %s: %s", entry.Label(), strings.Join(removed, ", "))
				}
			}()
		}
		syncs.Wait()
		policy, err := builder.Build()
		var fileErrs proxy.PolicyFileErrors
		if errors.As(err, &fileErrs) {
			for _, fileErr := range fileErrs {
				logger.Printf("agent-proxy: %v", fileErr)
			}
		} else if err != nil {
			utils.HandleError(err, "unable to load the proxy state")
		}
		if len(policy.Links) == 0 {
			logger.Printf("agent-proxy: no config has been added, so every connection is refused. Run: %s proxy configs add -p <project> -c <config>", hintProgram(cmd))
		}

		events, eventsLog, err := proxy.OpenEventSink(run, logOut)
		if err != nil {
			utils.HandleError(err, "unable to open the proxy's events file")
		}
		defer eventsLog.Close()

		server, err := newProxyServer(proxy.Options{
			ListenAddr:         address,
			MaskKey:            maskKey,
			Policy:             policy,
			DataDir:            proxy.Root(),
			LogWriter:          logOut,
			UpstreamProxy:      upstreamProxy,
			AllowPrivateEgress: allowPrivateEgress,
			Events:             events,
			RunID:              run,
		})
		if err != nil {
			utils.HandleError(err)
		}

		if reloader, ok := server.(proxy.Reloader); ok {
			reload := proxy.ReloadOnChange(reloader, builder, policy, logger.Printf)
			reported := address
			go watcher.Watch(ctx, configCheckInterval, func() {
				reload()
				if next, err := proxy.LoadState(); err == nil && next.ListenAddress != reported && !cmd.Flags().Changed("address") {
					reported = next.ListenAddress
					if reported != address {
						logger.Printf("agent-proxy: listen_address is now %s. It takes effect when the proxy restarts", reported)
					}
				}
			}, func(path string) {
				logger.Printf("agent-proxy: %s is gone. The running policy is unchanged", path)
			})
		}

		if !isLoopbackAddress(address) {
			logger.Printf("agent-proxy: listening on %s, which other machines may reach. Every client still needs a link token", address)
		}
		if upstreamProxy != "" {
			logger.Printf("agent-proxy: outbound connections go through %s", upstreamProxy)
		}
		if allowPrivateEgress {
			logger.Printf("agent-proxy: connections to loopback and private addresses are allowed")
		}
		if label := proxy.LabelOf(policy); label != "" {
			utils.Log(fmt.Sprintf("Serving %s", label))
		}
		utils.Log(fmt.Sprintf("Starting the proxy on %s (press Ctrl-C to stop)", address))
		utils.Log(fmt.Sprintf("Logs: %s", logPath))
		if err := server.Start(ctx); err != nil {
			utils.HandleError(err)
		}
	},
}

var proxyStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop the running proxy",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		info, running, err := proxy.ReadLock()
		if err != nil {
			utils.HandleError(err, "unable to read the proxy lock")
		}
		if !running {
			utils.Print("Proxy not running")
			return
		}
		if info.PID == 0 {
			utils.HandleError(fmt.Errorf("the proxy lock at %s is held but names no process", proxy.RunLockPath()))
		}
		process, err := os.FindProcess(info.PID)
		if err == nil {
			err = process.Signal(syscall.SIGTERM)
		}
		if err != nil {
			utils.HandleError(err, fmt.Sprintf("unable to stop the proxy (PID %d)", info.PID))
		}
		if !proxy.WaitForUnlock(proxyStopTimeout) {
			utils.HandleError(fmt.Errorf("the proxy (PID %d) is still running after %s", info.PID, proxyStopTimeout))
		}
		utils.Print(fmt.Sprintf("Stopped the proxy on %s", info.ListenAddress))
	},
}

// proxyStopTimeout is how long proxy stop waits for the proxy to exit.
const proxyStopTimeout = 10 * time.Second

// proxyStatus is what proxy status --json prints. The app reads this shape.
type proxyStatus struct {
	Running        bool   `json:"running"`
	PID            int    `json:"pid,omitempty"`
	ListenAddress  string `json:"listen_address,omitempty"`
	Version        string `json:"version,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	Run            string `json:"run,omitempty"`
	EventsPath     string `json:"events_path"`
	StatePath      string `json:"state_path"`
	GlobalLink     string `json:"global_link"`
	DefaultUnbound string `json:"default_unbound"`
}

var proxyStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show whether the proxy is running",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		info, running, err := proxy.ReadLock()
		if err != nil {
			utils.HandleError(err, "unable to read the proxy lock")
		}
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		status := proxyStatus{
			Running:        running,
			EventsPath:     proxy.EventsPath(),
			StatePath:      proxy.StatePath(),
			GlobalLink:     state.GlobalLink,
			DefaultUnbound: state.DefaultUnbound,
		}
		if status.DefaultUnbound == "" {
			status.DefaultUnbound = "deny"
		}
		if running {
			status.PID, status.ListenAddress, status.Version, status.StartedAt, status.Run = info.PID, info.ListenAddress, info.Version, info.StartedAt, info.Run
		}
		if utils.OutputJSON {
			printer.JSON(status)
			return
		}
		if running {
			utils.Print(fmt.Sprintf("Proxy running on %s (PID %d, version %s, started %s)", status.ListenAddress, status.PID, status.Version, status.StartedAt))
		} else {
			utils.Print("Proxy not running")
		}
		utils.Print(fmt.Sprintf("State: %s", status.StatePath))
	},
}

// ensureProxyState loads proxy.yaml, and writes it when it is missing so the user has
// a file to edit.
func ensureProxyState() (*proxy.ProxyState, error) {
	var state *proxy.ProxyState
	err := proxy.WithWriteLock(func() error {
		var err error
		if state, err = proxy.LoadState(); err != nil {
			return err
		}
		if _, err := os.Stat(proxy.StatePath()); errors.Is(err, os.ErrNotExist) {
			return proxy.SaveState(state)
		}
		return nil
	})
	return state, err
}

// newRunID names one run of the proxy.
func newRunID() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "r_" + hex.EncodeToString(b), nil
}

// isLoopbackAddress reports whether addr only accepts connections from this machine.
func isLoopbackAddress(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// newProxyServer builds the proxy that proxy start runs. It is a variable for the
// end-to-end tests only, which replace it to trust a local upstream's certificate. A
// replacement can weaken how the proxy checks upstream TLS, so it must keep every
// setting of the options it is given.
var newProxyServer = proxy.NewServer

// configCheckInterval is how often a running proxy looks for a saved change.
const configCheckInterval = 250 * time.Millisecond

func init() {
	proxyStartCmd.Flags().String("address", "127.0.0.1:14322", "address the proxy listens on (default listen_address in proxy.yaml)")
	proxyStartCmd.Flags().String("log-file", "", "write proxy logs to this file (default ~/.doppler/proxy/proxy.log)")
	proxyStartCmd.Flags().StringSlice("passthrough", nil, "extra hostnames to blind-tunnel, added to the passthrough list in proxy.yaml")
	proxyStartCmd.Flags().String("upstream-proxy", "", "chain the proxy's own outbound connections through another HTTP proxy (e.g. http://127.0.0.1:3128 in a devcontainer)")
	proxyStartCmd.Flags().Bool("allow-private-egress", false, "let the proxy connect to loopback and private-network addresses (local development against a local upstream only)")

	proxyCmd.AddCommand(proxyBindingsCmd)
	proxyCmd.AddCommand(proxyStartCmd)
	proxyCmd.AddCommand(proxyStopCmd)
	proxyCmd.AddCommand(proxyStatusCmd)
	rootCmd.AddCommand(proxyCmd)
}
