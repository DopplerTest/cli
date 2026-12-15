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
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/DopplerHQ/cli/pkg/configuration"
	"github.com/DopplerHQ/cli/pkg/http"
	"github.com/DopplerHQ/cli/pkg/models"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/DopplerHQ/cli/pkg/version"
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
		current := os.Environ()
		changed := map[string]string{}
		kept := map[string]bool{}
		for _, entry := range run.environ(current) {
			name, value, _ := strings.Cut(entry, "=")
			kept[name] = true
			if !slices.Contains(current, entry) {
				changed[name] = value
			}
		}
		// The variables the run leaves out, such as the user's own DOPPLER_TOKEN when the
		// link has no placeholder for it.
		var removed []string
		for _, entry := range current {
			if name, _, _ := strings.Cut(entry, "="); !kept[name] {
				removed = append(removed, name)
			}
		}
		slices.Sort(removed)
		switch format {
		case "json":
			out, err := json.MarshalIndent(changed, "", "  ")
			if err != nil {
				utils.HandleError(err)
			}
			fmt.Println(string(out))
		case "docker":
			// docker run --env-file reads one variable per line.
			for _, name := range slices.Sorted(maps.Keys(changed)) {
				if strings.ContainsAny(changed[name], "\r\n") {
					utils.HandleError(fmt.Errorf("%s holds a line break, which --format docker cannot carry. Use --format env or json", name))
				}
			}
			fmt.Println(strings.Join(utils.MapToEnvFormat(changed, false), "\n"))
		default:
			var lines []string
			for _, name := range removed {
				lines = append(lines, "unset "+shellWord(name))
			}
			fmt.Println(strings.Join(append(lines, shellExports(changed)...), "\n"))
		}
	},
}

// shellExports writes env as export lines that eval and source both read as the
// literal values, set for the shell's child processes too.
func shellExports(env map[string]string) []string {
	var lines []string
	for _, name := range slices.Sorted(maps.Keys(env)) {
		lines = append(lines, fmt.Sprintf("export %s=%s", name, shellWord(env[name])))
	}
	return lines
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
	data, err := readLinkEnv(*link)
	switch {
	case errors.Is(err, os.ErrNotExist), errors.Is(err, errLinkEnvOtherConfig):
		utils.HandleError(fmt.Errorf("The proxy has not loaded %s yet. Check the proxy log: %s", entry.Label(), proxy.LogPath()))
	case errors.Is(err, errConfigNotServed) && proxy.OverProtectionBudget(info.Run, entry.ID):
		utils.HandleError(fmt.Errorf("The proxy is not serving %s because its secrets are larger than the proxy can protect in one session. Use a config with fewer or smaller secrets. Check the proxy log: %s", entry.Label(), proxy.LogPath()))
	case errors.Is(err, errConfigNotServed):
		utils.HandleError(fmt.Errorf("The proxy is not serving %s. Check the proxy log: %s", entry.Label(), proxy.LogPath()))
	case err != nil:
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

// newLinkWait is how long proxy env and proxy run wait for a running proxy to write a
// link's env file: after the link is made, or after proxy use moves it to another
// config.
const newLinkWait = 10 * time.Second

var (
	// errLinkEnvOtherConfig is an env file the proxy still has for the config the link
	// had before.
	errLinkEnvOtherConfig = errors.New("the env file is for another config")
	// errConfigNotServed is an env file for the link's config that the proxy wrote
	// while it does not serve that config.
	errConfigNotServed = errors.New("the proxy does not serve the config")
)

// readLinkEnv reads the env file of link once the proxy has written it for the link's
// config. A missing file is waited for when the link was made in the last newLinkWait,
// and a file for another config is waited for up to newLinkWait from now, so a link
// made or moved by proxy link, proxy use or this command is used at once.
func readLinkEnv(link proxy.LinkEntry) ([]byte, error) {
	newLinkDeadline := time.Now()
	if created, err := time.Parse(time.RFC3339, link.CreatedAt); err == nil {
		newLinkDeadline = created.Add(newLinkWait)
	}
	movedDeadline := time.Now().Add(newLinkWait)
	path := proxy.LinkEnvPath(link.ID)
	for {
		config, served, err := agentproxy.ReadAgentEnvConfig(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			if time.Now().After(newLinkDeadline) {
				return nil, err
			}
		case err == nil && config == link.Config && !served:
			return nil, errConfigNotServed
		case err == nil && config == link.Config:
			return os.ReadFile(path)
		case time.Now().After(movedDeadline):
			if err != nil {
				return nil, err
			}
			return nil, errLinkEnvOtherConfig
		}
		time.Sleep(50 * time.Millisecond)
	}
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
	agentEnv := append(append([]string{"HTTPS_PROXY=" + r.proxyURL, "HTTP_PROXY=" + r.proxyURL}, r.entries...), proxyRunMarkEnv+"="+r.link.ID)
	if marked := proxyRunLink(); marked == "" {
		startDir, err := resolvedDirectory("")
		if err != nil {
			utils.HandleError(err)
		}
		agentEnv = append(agentEnv, proxyRunStartDirEnv+"="+startDir, proxyRunStartLinkEnv+"="+r.link.ID)
	} else if marked != r.link.ID {
		base = withoutLinkEnv(base, marked)
	}
	return proxy.RunEnv{
		Base:     base,
		AgentEnv: agentEnv,
		CAFiles:  files,
		Config:   r.policy,
	}.Environ()
}

// withoutLinkEnv is base without the placeholders the env file of link sets, so a command
// moved to another link inside a run gets none of the placeholders of the link it was
// started with, which the proxy refuses on any other link.
func withoutLinkEnv(base []string, link string) []string {
	data, err := os.ReadFile(proxy.LinkEnvPath(link))
	if err != nil {
		return base
	}
	var names []string
	for _, entry := range proxy.ParseAgentEnv(string(data)) {
		if name, _, _ := strings.Cut(entry, "="); !slices.Contains(proxyEnvNames, name) {
			names = append(names, name)
		}
	}
	return slices.DeleteFunc(slices.Clone(base), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return slices.Contains(names, name)
	})
}

// resolveProxyLink finds the link a process gets, in this order: --link, --global, the
// link for the directory, a new link for the directory's doppler setup scope, the
// global link.
func resolveProxyLink(cmd *cobra.Command) (*proxy.ProxyState, *proxy.LinkEntry, *proxy.ConfigEntry) {
	state, link, entry := findProxyLink(cmd)
	if link == nil {
		utils.HandleError(noConfigAddedError(cmd))
	}
	return state, link, entry
}

// findProxyLink is resolveProxyLink with no link, rather than an error, when no
// flag names one, the directory has no link and no setup, and no config is added.
func findProxyLink(cmd *cobra.Command) (*proxy.ProxyState, *proxy.LinkEntry, *proxy.ConfigEntry) {
	state, err := proxy.LoadState()
	if err != nil {
		utils.HandleError(err)
	}
	found := func(link *proxy.LinkEntry) (*proxy.ProxyState, *proxy.LinkEntry, *proxy.ConfigEntry) {
		entry, _ := state.FindConfig(link.Config)
		return state, link, entry
	}
	// Inside a proxy run the link is the run's own: its start link, or the link of a
	// folder under the folder it started in. Another one, or a directory whose link may
	// not exist yet, is refused, so a tool cannot move itself to other secrets.
	if marked := proxyRunLink(); marked != "" {
		id, _ := cmd.Flags().GetString("link")
		useGlobal, _ := cmd.Flags().GetBool("global")
		dir, _ := cmd.Flags().GetString("dir")
		other := ""
		switch {
		case id != "" && id != marked:
			other = " --link " + shellWord(id)
		case useGlobal && state.GlobalLink != marked:
			other = " --global"
		case cmd.Flags().Changed("dir"):
			other = " --dir " + shellWord(dir)
		}
		if other != "" {
			utils.HandleError(notInsideProxyRun(hintCommand(cmd) + other))
		}
		if !cmd.Flags().Changed("link") && !cmd.Flags().Changed("global") {
			if link, ok := runFolderLink(state); ok {
				return found(link)
			}
		}
		link, ok := state.FindLink(marked)
		if !ok {
			utils.HandleError(fmt.Errorf("there is no link %s", marked))
		}
		return found(link)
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

	flag, _ := cmd.Flags().GetString("dir")
	dir, err := resolvedDirectory(flag)
	if err != nil {
		utils.HandleError(err)
	}
	if cmd.Flags().Changed("dir") {
		if scope, err := configuration.NormalizeScope(dir); err == nil {
			configuration.Scope = scope
		}
	}
	localConfig := configuration.LocalConfig(cmd)
	project, config := localConfig.EnclaveProject.Value, localConfig.EnclaveConfig.Value
	scopeDir, setUp := setupScopeDir(localConfig, dir)
	if link, ok := state.LinkFor(dir); ok {
		if project != "" && config != "" {
			warnSetupDiffers(cmd, state, *link, project, config, scopeDir, setUp)
		}
		return found(link)
	}

	if project != "" && config != "" {
		scoped, err := state.ResolveConfig(project + "/" + config)
		if err != nil && !errors.Is(err, proxy.ErrConfigNotAdded) {
			utils.HandleError(err)
		}
		if !setUp {
			// A project and config from the environment, a flag or a setup of the whole
			// machine can change from one command to the next, so they make no link, and
			// a config they name is not added for them.
			if err != nil && len(state.Configs) > 0 {
				scoped, err = findRenamedConfig(state, localConfig)
			}
			if err == nil && hasGlobal && global.Config == scoped.ID {
				return found(global)
			}
			label := project + "/" + config
			addStep := fmt.Sprintf("%s proxy configs add -p %s -c %s", hintProgram(cmd), shellWord(project), shellWord(config))
			run := addStep
			if len(state.Configs) > 0 {
				if err == nil {
					label = scoped.Label()
					run = ""
				} else {
					run += ", then "
				}
				run += fmt.Sprintf("%s proxy link %s, or pass --global", hintProgram(cmd), shellWord(label))
			}
			utils.HandleError(fmt.Errorf("%s comes from the environment, a flag or a setup of the whole machine, not from a %s setup of this directory, so no link is made for it. Run: %s", label, version.ProgramName, run))
		}
		if err != nil {
			requireProxyLogin(cmd).retryCleanup(false)
			_, entry, err := addProxyConfig(localConfig, "")
			// A config renamed in Doppler is still added under its old name.
			var already *configAddedError
			switch {
			case errors.As(err, &already):
				scoped = &already.Entry
			case err != nil:
				utils.HandleError(err, fmt.Sprintf("unable to add %s/%s to the proxy", project, config))
			default:
				utils.LogWarning(fmt.Sprintf("Added %s to the proxy, for this directory's %s setup", entry.Label(), version.ProgramName))
				scoped = entry
			}
		}
		linked, link := linkSetupScope(*scoped, scopeDir, dir)
		entry, _ := linked.FindConfig(link.Config)
		return linked, link, entry
	}

	if !hasGlobal {
		return state, nil, nil
	}
	return found(global)
}

// findRenamedConfig finds the added config that the project and config of localConfig
// name in Doppler now, for a config renamed since it was added. It reads the config
// with the user's login and adds nothing. It returns ErrConfigNotAdded when there is
// no login, the read fails, or no added config has that ID.
func findRenamedConfig(state *proxy.ProxyState, localConfig models.ScopedOptions) (*proxy.ConfigEntry, error) {
	login := localConfig.Token.Value
	if login == "" {
		return nil, proxy.ErrConfigNotAdded
	}
	info, apiErr := http.GetConfig(localConfig.APIHost.Value, utils.GetBool(localConfig.VerifyTLS.Value, true), login, localConfig.EnclaveProject.Value, localConfig.EnclaveConfig.Value)
	if !apiErr.IsNil() || info.Slug == "" {
		return nil, proxy.ErrConfigNotAdded
	}
	entry, ok := state.FindConfig(info.Slug)
	if !ok {
		return nil, proxy.ErrConfigNotAdded
	}
	return entry, nil
}

// warnSetupDiffers says so when the project and config this directory is set up for
// are not the config its link uses, since proxy run then reads another config than
// doppler run does, and says how to follow the setup.
func warnSetupDiffers(cmd *cobra.Command, state *proxy.ProxyState, link proxy.LinkEntry, project, config, scopeDir string, setUp bool) {
	label := project + "/" + config
	scoped, err := state.ResolveConfig(label)
	if err == nil && scoped.ID == link.Config {
		return
	}
	var steps []string
	if err != nil {
		steps = append(steps, fmt.Sprintf("%s proxy configs add -p %s -c %s", hintProgram(cmd), shellWord(project), shellWord(config)))
	} else {
		label = scoped.Label()
	}
	if setUp && len(scopeDir) > len(link.Dir) {
		steps = append(steps, fmt.Sprintf("%s proxy link %s --dir %s", hintProgram(cmd), shellWord(label), shellWord(scopeDir)))
	} else {
		steps = append(steps, fmt.Sprintf("%s proxy use %s --link %s", hintProgram(cmd), shellWord(label), link.ID))
	}
	uses := link.Config
	if entry, ok := state.FindConfig(link.Config); ok {
		uses = entry.Label()
	}
	utils.LogWarning(fmt.Sprintf("This directory is set up for %s, and the link of %s uses %s. To follow the setup, run: %s", label, link.Dir, uses, strings.Join(steps, ", then ")))
}

// linkSetupScope links scopeDir, the folder whose doppler setup names entry, to entry,
// and returns the state the link was saved in with the link dir now uses. Another
// command may have linked dir meanwhile, and then its link is used.
func linkSetupScope(entry proxy.ConfigEntry, scopeDir, dir string) (*proxy.ProxyState, *proxy.LinkEntry) {
	var saved *proxy.ProxyState
	var linkID string
	made := false
	err := proxy.WithWriteLock(func() error {
		current, err := proxy.LoadState()
		if err != nil {
			return err
		}
		saved = current
		if existing, ok := current.LinkFor(dir); ok {
			linkID = existing.ID
			return nil
		}
		if _, ok := current.FindConfig(entry.ID); !ok {
			return fmt.Errorf("%s was removed from the proxy", entry.Label())
		}
		link, _, err := current.LinkDirectory(entry.ID, scopeDir, time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			return err
		}
		linkID, made = link.ID, true
		return proxy.SaveState(current)
	})
	if err != nil {
		utils.HandleError(err, fmt.Sprintf("unable to link %s to %s", scopeDir, entry.Label()))
	}
	if made {
		utils.LogWarning(fmt.Sprintf("Linked %s to %s, for its %s setup", scopeDir, entry.Label(), version.ProgramName))
	}
	link, _ := saved.FindLink(linkID)
	return saved, link
}

// setupScopeDir returns the folder that a doppler setup holding dir was saved for, the
// deeper of the project's and the config's, so every folder inside it gets one link.
// It returns false when the project or config comes from the environment, a flag or a
// setup of the whole machine.
func setupScopeDir(localConfig models.ScopedOptions, dir string) (string, bool) {
	scope := ""
	for _, option := range []models.ScopedOption{localConfig.EnclaveProject, localConfig.EnclaveConfig} {
		if option.Source != models.ConfigFileSource.String() || option.Scope == "" {
			return "", false
		}
		if len(option.Scope) > len(scope) {
			scope = option.Scope
		}
	}
	resolved, err := resolvedDirectory(scope)
	if err != nil || resolved == string(filepath.Separator) || !proxy.DirHolds(resolved, dir) {
		return "", false
	}
	return resolved, true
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
