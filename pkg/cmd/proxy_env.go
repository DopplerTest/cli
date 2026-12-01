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
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/DopplerHQ/cli/pkg/configuration"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	agentproxy "github.com/DopplerTest/agent-proxy"
	"github.com/spf13/cobra"
)

// proxyEnvFormats are the formats proxy env prints, the CLI's own (D24).
var proxyEnvFormats = []string{"env", "docker", "json"}

var proxyEnvCmd = &cobra.Command{
	Use:   "env",
	Short: "Print the environment that sends a process through the proxy",
	Long: `Print the variables that send a process through the proxy: the proxy address
with the link's token, the CA files, and the link's placeholders. The link is the
one --link names, the global link with --global, or else the link for the
directory: the config its doppler setup scope names, or the global link.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		format, _ := cmd.Flags().GetString("format")
		if utils.OutputJSON {
			format = "json"
		}
		if !slices.Contains(proxyEnvFormats, format) {
			utils.HandleError(fmt.Errorf("--format must be one of %s", strings.Join(proxyEnvFormats, ", ")))
		}
		run := prepareProxyRun(cmd)
		changed := map[string]string{}
		for _, entry := range run.environ(os.Environ()) {
			if !slices.Contains(os.Environ(), entry) {
				name, value, _ := strings.Cut(entry, "=")
				changed[name] = value
			}
		}
		switch format {
		case "json":
			out, err := json.MarshalIndent(changed, "", "  ")
			if err != nil {
				utils.HandleError(err)
			}
			fmt.Println(string(out))
		case "docker":
			fmt.Println(strings.Join(utils.MapToEnvFormat(changed, false), "\n"))
		default:
			fmt.Println(strings.Join(utils.MapToEnvFormat(changed, true), "\n"))
		}
	},
}

// proxyRun is what a process needs to go through the proxy for one link.
type proxyRun struct {
	link     proxy.LinkEntry
	entry    proxy.ConfigEntry
	caPath   string // --ca-path, the path a container finds the CA bundle at, or ""
	entries  []string
	policy   *proxy.ProxyConfig
	proxyURL string
}

// proxyEnvNames are the variables of a link's env file that the CLI sets itself.
var proxyEnvNames = []string{"HTTPS_PROXY", "HTTP_PROXY", "NODE_EXTRA_CA_CERTS", "CURL_CA_BUNDLE", "SSL_CERT_FILE", "GIT_SSL_CAINFO", "REQUESTS_CA_BUNDLE"}

// prepareProxyRun finds the link for the command's flags and directory, checks that
// a proxy is serving it, and reads its placeholders. It exits with a message the user
// can act on when any of that fails.
func prepareProxyRun(cmd *cobra.Command) proxyRun {
	_, link, entry := resolveProxyLink(cmd)

	info, running, err := proxy.ReadLock()
	if err != nil {
		utils.HandleError(err, "unable to read the proxy lock")
	}
	if !running {
		utils.HandleError(fmt.Errorf("Proxy not running. Start it first: %s proxy start", hintProgram(cmd)))
	}
	data, err := os.ReadFile(proxy.LinkEnvPath(link.ID))
	if errors.Is(err, os.ErrNotExist) {
		utils.HandleError(fmt.Errorf("The proxy has not loaded %s yet. Check the proxy log: %s", entry.Label(), proxy.LogPath()))
	}
	if err != nil {
		utils.HandleError(err)
	}
	var entries []string
	for _, e := range proxy.ParseAgentEnv(string(data)) {
		name, _, _ := strings.Cut(e, "=")
		if !slices.Contains(proxyEnvNames, name) {
			entries = append(entries, e)
		}
	}
	policy, _, err := proxy.LoadPolicyFile(proxy.ConfigPolicyPath(entry.ID))
	if err != nil {
		utils.LogWarning(fmt.Sprintf("The policy file of %s does not load, so its AWS region is not set: %v", entry.Label(), err))
		policy = &proxy.ProxyConfig{}
	}
	proxyURL := agentproxy.ProxyURL(info.ListenAddress, link.Token)
	if host, _ := cmd.Flags().GetString("proxy-host"); host != "" {
		proxyURL = withProxyHost(proxyURL, host)
	}
	caPath, _ := cmd.Flags().GetString("ca-path")
	return proxyRun{link: *link, entry: *entry, caPath: caPath, entries: entries, policy: policy, proxyURL: proxyURL}
}

// withProxyHost puts host in place of the host of proxyURL and keeps its port and
// token, for a client that reaches the proxy by another name.
func withProxyHost(proxyURL, host string) string {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return proxyURL
	}
	_, port, _ := net.SplitHostPort(u.Host)
	u.Host = net.JoinHostPort(host, port)
	return u.String()
}

// environ is base with the proxy's variables added. It writes the CA files into the
// link's folder. With --ca-path it writes one bundle there for a container to mount at
// that path, and points every CA variable at that path.
func (r proxyRun) environ(base []string) []string {
	caCert, err := os.ReadFile(agentproxy.CACertPath(proxy.Root()))
	if err != nil {
		utils.HandleError(err, "unable to read the proxy's CA")
	}
	files := proxy.CAFiles(base, caCert, proxy.LinkDir(r.link.ID), os.ReadFile)
	if r.caPath == "" {
		for _, f := range files {
			if err := proxy.WriteFileAtomic(f.Path, f.Content); err != nil {
				utils.HandleError(err, "unable to write the CA files")
			}
		}
	}
	// Node reads none of the bundle variables. CAFiles gives it a file only when the
	// user has their own, so otherwise it gets the proxy's CA, which it adds to its roots.
	hasNodeFile := false
	for _, f := range files {
		hasNodeFile = hasNodeFile || slices.Contains(f.Variables, "NODE_EXTRA_CA_CERTS")
	}
	if !hasNodeFile {
		files = append(files, proxy.CAFile{Path: agentproxy.CACertPath(proxy.Root()), Variables: []string{"NODE_EXTRA_CA_CERTS"}})
	}
	if r.caPath != "" {
		// A client in a container sees only the one file at --ca-path, so it gets the
		// whole bundle: this machine's roots, the user's own bundles and the proxy's
		// CA. The container's own roots cannot be read from here.
		bundle := proxy.ContainerBundlePath(r.link.ID)
		content := files[0].Content
		// Every variable names the one file, so the roots of the user's own
		// NODE_EXTRA_CA_CERTS go into it too.
		for _, f := range files[1:] {
			content = append(content, f.Content...)
		}
		if err := proxy.WriteFileAtomic(bundle, content); err != nil {
			utils.HandleError(err, "unable to write the CA bundle")
		}
		holds := "this machine's root certificates and the proxy's CA"
		if strings.Count(string(content), "BEGIN CERTIFICATE") <= strings.Count(string(caCert), "BEGIN CERTIFICATE") {
			holds = "only the proxy's CA, since no root certificates were found on this machine"
		}
		utils.LogWarning(fmt.Sprintf("Mount %s at %s. It holds %s.", bundle, r.caPath, holds))
		for i := range files {
			files[i].Path = r.caPath
		}
	}
	return proxy.RunEnv{
		Base:     base,
		AgentEnv: append([]string{"HTTPS_PROXY=" + r.proxyURL, "HTTP_PROXY=" + r.proxyURL}, r.entries...),
		CAFiles:  files,
		Config:   r.policy,
	}.Environ()
}

// resolveProxyLink finds the link a process gets, in this order: --link, --global, the
// link for the directory, the directory's doppler setup scope, the global link.
func resolveProxyLink(cmd *cobra.Command) (*proxy.ProxyState, *proxy.LinkEntry, *proxy.ConfigEntry) {
	state, err := proxy.LoadState()
	if err != nil {
		utils.HandleError(err)
	}
	found := func(link *proxy.LinkEntry) (*proxy.ProxyState, *proxy.LinkEntry, *proxy.ConfigEntry) {
		entry, _ := state.FindConfig(link.Config)
		return state, link, entry
	}
	if id, _ := cmd.Flags().GetString("link"); id != "" {
		link, ok := state.FindLink(id)
		if !ok {
			utils.HandleError(fmt.Errorf("there is no link %s", id))
		}
		return found(link)
	}
	global, hasGlobal := state.FindLink(state.GlobalLink)
	if useGlobal, _ := cmd.Flags().GetBool("global"); useGlobal {
		if !hasGlobal {
			utils.HandleError(noConfigAddedError(cmd))
		}
		return found(global)
	}

	dir, _ := cmd.Flags().GetString("dir")
	if dir == "" {
		dir, _ = os.Getwd()
	}
	dir, err = filepath.Abs(dir)
	if err == nil {
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			dir = resolved
		}
	}
	if link, ok := state.LinkFor(dir); ok {
		return found(link)
	}

	if cmd.Flags().Changed("dir") {
		if scope, err := configuration.NormalizeScope(dir); err == nil {
			configuration.Scope = scope
		}
	}
	localConfig := configuration.LocalConfig(cmd)
	project, config := localConfig.EnclaveProject.Value, localConfig.EnclaveConfig.Value
	if project != "" && config != "" {
		scoped, err := state.ResolveConfig(project + "/" + config)
		if err != nil && !errors.Is(err, proxy.ErrConfigNotAdded) {
			utils.HandleError(err)
		}
		if err != nil {
			requireProxyLogin(cmd).retryCleanup(false)
			added, entry, err := addProxyConfig(localConfig, "")
			// A config renamed in Doppler is still added under its old name.
			var already *configAddedError
			switch {
			case errors.As(err, &already):
				scoped, _ = state.FindConfig(already.Entry.ID)
			case err != nil:
				utils.HandleError(err, fmt.Sprintf("unable to add %s/%s to the proxy", project, config))
			default:
				utils.LogWarning(fmt.Sprintf("Added %s to the proxy, for this directory's doppler setup", entry.Label()))
				state, scoped = added, entry
				global, hasGlobal = state.FindLink(state.GlobalLink)
			}
		}
		if hasGlobal && global.Config == scoped.ID {
			return found(global)
		}
		served := ""
		if hasGlobal {
			entry, _ := state.FindConfig(global.Config)
			served = entry.Label()
		}
		utils.HandleError(fmt.Errorf("This directory is set up for %s, and the proxy serves %s. Run: %s proxy use %s, or pass --global", scoped.Label(), served, hintProgram(cmd), scoped.Label()))
	}

	if !hasGlobal {
		utils.HandleError(noConfigAddedError(cmd))
	}
	return found(global)
}

func noConfigAddedError(cmd *cobra.Command) error {
	return fmt.Errorf("No config has been added. Run: %s proxy configs add -p <project> -c <config>", hintProgram(cmd))
}

// addProxyLinkFlags adds the flags that choose a link.
func addProxyLinkFlags(cmd *cobra.Command) {
	cmd.Flags().String("dir", "", "the directory whose link to use (default the current directory)")
	cmd.Flags().String("link", "", "the link to use, by ID")
	cmd.Flags().Bool("global", false, "use the global link")
}

func init() {
	addProxyLinkFlags(proxyEnvCmd)
	proxyEnvCmd.Flags().String("format", "env", "output format: env, docker or json")
	proxyEnvCmd.Flags().String("proxy-host", "", "host the process reaches the proxy by, in place of the proxy's own")
	proxyEnvCmd.Flags().String("ca-path", "", "path a container mounts the CA bundle at, which every CA variable then names")
	proxyCmd.AddCommand(proxyEnvCmd)
}
