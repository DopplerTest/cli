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
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/DopplerHQ/cli/pkg/configuration"
	"github.com/DopplerHQ/cli/pkg/http"
	"github.com/DopplerHQ/cli/pkg/models"
	"github.com/DopplerHQ/cli/pkg/printer"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

var proxyConfigsCmd = &cobra.Command{
	Use:   "configs",
	Short: "Manage the Doppler configs the proxy can serve",
	Args:  cobra.NoArgs,
}

var proxyConfigsAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a Doppler config to the proxy",
	Long: `Add a Doppler config to the proxy. The proxy reads the config with a new
read-only service token, so it keeps serving after you switch workplace.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		localConfig := configuration.LocalConfig(cmd)
		unbound, _ := cmd.Flags().GetString("unbound")
		if localConfig.EnclaveProject.Value == "" || localConfig.EnclaveConfig.Value == "" {
			utils.HandleError(fmt.Errorf("no project/config selected. Run `%s setup`, or pass --project and --config", hintProgram(cmd)))
		}
		requireProxyLogin(cmd).retryCleanup(false)
		state, entry, err := addProxyConfig(localConfig, unbound)
		if err != nil {
			utils.HandleError(err)
		}
		if utils.OutputJSON {
			printer.JSON(proxyConfigViewOf(state, *entry))
			return
		}
		utils.Print(fmt.Sprintf("Added %s (%s)", entry.Label(), entry.ID))
		utils.Print(fmt.Sprintf("Policy: %s", proxy.ConfigPolicyPath(entry.ID)))
	},
}

var proxyConfigsListCmd = &cobra.Command{
	Use:   "list",
	Short: "List the configs added to the proxy",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		views := make([]proxyConfigView, 0, len(state.Configs))
		for _, c := range state.Configs {
			views = append(views, proxyConfigViewOf(state, c))
		}
		if utils.OutputJSON {
			printer.JSON(views)
			return
		}
		rows := make([][]string, 0, len(views))
		for _, v := range views {
			var links []string
			for _, l := range v.Links {
				if l.Global {
					links = append(links, l.ID+" (global)")
				} else {
					links = append(links, l.ID)
				}
			}
			rows = append(rows, []string{v.Label, v.ID, v.WorkplaceName, v.Unbound, strings.Join(links, ", ")})
		}
		printer.Table([]string{"config", "id", "workplace", "unbound", "links"}, rows, printer.TableOptions())
	},
}

var proxyConfigsNamesCmd = &cobra.Command{
	Use:   "names <config>",
	Short: "Print the secret names of a config added to the proxy",
	Long: `Print the secret names of a config added to the proxy, read with the config's own
service token, so a config from another workplace still lists. The config is a
config ID or <project>/<config>.`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := addedConfig(cmd, state, args[0])
		names, err := proxy.SourceForConfig(*entry, configuration.LocalConfig(cmd)).List(context.Background())
		if err != nil {
			utils.HandleError(err, fmt.Sprintf("unable to list the secrets of %s", entry.Label()))
		}
		if utils.OutputJSON {
			printer.JSON(names)
			return
		}
		for _, name := range names {
			fmt.Println(name)
		}
	},
}

// addedConfig returns the added config ref names, or exits with a message that says
// how to add it.
func addedConfig(cmd *cobra.Command, state *proxy.ProxyState, ref string) *proxy.ConfigEntry {
	entry, err := state.ResolveConfig(ref)
	if errors.Is(err, proxy.ErrConfigNotAdded) {
		utils.HandleError(fmt.Errorf("%s has not been added to the proxy. Run: %s proxy configs add", ref, hintProgram(cmd)))
	}
	if err != nil {
		utils.HandleError(err)
	}
	return entry
}

// proxyConfigView is one config as configs list --json prints it. The app reads this
// shape, so a field is only ever added.
type proxyConfigView struct {
	proxy.ConfigEntry
	Label      string          `json:"label"`
	PolicyPath string          `json:"policy_path"`
	Unbound    string          `json:"unbound"`
	Links      []proxyLinkView `json:"links"`
}

type proxyLinkView struct {
	ID        string `json:"id"`
	Dir       string `json:"dir"`
	Global    bool   `json:"global"`
	CreatedAt string `json:"created_at"`
}

func proxyConfigViewOf(state *proxy.ProxyState, entry proxy.ConfigEntry) proxyConfigView {
	view := proxyConfigView{
		ConfigEntry: entry,
		Label:       entry.Label(),
		PolicyPath:  proxy.ConfigPolicyPath(entry.ID),
		Links:       []proxyLinkView{},
	}
	if policy, _, err := proxy.LoadPolicyFile(view.PolicyPath); err == nil {
		view.Unbound = policy.Unbound
		if view.Unbound == "" {
			view.Unbound = "deny"
		}
	}
	for _, l := range state.LinksFor(entry.ID) {
		view.Links = append(view.Links, proxyLinkViewOf(state, l))
	}
	return view
}

func proxyLinkViewOf(state *proxy.ProxyState, link proxy.LinkEntry) proxyLinkView {
	return proxyLinkView{ID: link.ID, Dir: link.Dir, Global: link.ID == state.GlobalLink, CreatedAt: link.CreatedAt}
}

// addProxyConfig adds the project and config in localConfig to the proxy, reading it
// from then on with a new read-only service token that localConfig's login creates.
// The first config added also gets the global link. unbound, when set, replaces
// default_unbound from proxy.yaml in the new policy file.
func addProxyConfig(localConfig models.ScopedOptions, unbound string) (*proxy.ProxyState, *proxy.ConfigEntry, error) {
	utils.RequireValue("token", localConfig.Token.Value)
	if unbound != "" && unbound != "deny" && unbound != "trust-first-use" {
		return nil, nil, fmt.Errorf("--unbound must be deny or trust-first-use, got %q", unbound)
	}
	host := localConfig.APIHost.Value
	verifyTLS := utils.GetBool(localConfig.VerifyTLS.Value, true)
	login := localConfig.Token.Value
	project, config := localConfig.EnclaveProject.Value, localConfig.EnclaveConfig.Value

	info, apiErr := http.GetConfig(host, verifyTLS, login, project, config)
	if !apiErr.IsNil() {
		return nil, nil, fmt.Errorf("%s: %w", apiErr.Message, apiErr.Unwrap())
	}
	if info.Slug == "" {
		return nil, nil, fmt.Errorf("Doppler returned no ID for %s/%s", project, config)
	}
	if !proxy.ValidSlug(info.Slug) {
		return nil, nil, fmt.Errorf("Doppler returned the ID %q for %s/%s, which is not a valid config ID", info.Slug, project, config)
	}
	state, err := proxy.LoadState()
	if err != nil {
		return nil, nil, err
	}
	if existing, ok := state.FindConfig(info.Slug); ok {
		return nil, nil, alreadyAddedError(existing)
	}
	actor, apiErr := http.GetActorInfo(host, verifyTLS, login)
	if !apiErr.IsNil() {
		return nil, nil, fmt.Errorf("%s: %w", apiErr.Message, apiErr.Unwrap())
	}
	hostname, _ := os.Hostname()
	tokenName := fmt.Sprintf("agent-proxy %s/%s (%s)", project, config, hostname)

	now := time.Now().UTC().Format(time.RFC3339)
	entry := proxy.ConfigEntry{
		ID:            info.Slug,
		Project:       project,
		Config:        config,
		WorkplaceSlug: actor.Workplace.Slug,
		WorkplaceName: actor.Workplace.Name,
		TokenName:     tokenName,
		AddedAt:       now,
	}
	// The token is minted under the write lock, right before the save that keeps a
	// cleanup record of it, so a command stopped while it waits for the lock leaves no
	// token behind. The token is used by nothing until the entry is saved, in the same
	// lock, with the save that drops the record. Any failure after the mint revokes the
	// token, and removes the config's folder when this run made it.
	owner := proxyLogin{options: localConfig, workplace: actor.Workplace.Slug}
	var token models.ConfigServiceToken
	var minted proxy.CleanupEntry
	var kept *proxy.CleanupEntry
	madeDir := false
	var saved *proxy.ProxyState
	err = proxy.WithWriteLock(func() error {
		state, err := proxy.LoadState()
		if err != nil {
			return err
		}
		if existing, ok := state.FindConfig(entry.ID); ok {
			return alreadyAddedError(existing)
		}
		created, apiErr := http.CreateConfigServiceToken(host, verifyTLS, login, project, config, tokenName, time.Time{}, "read")
		if !apiErr.IsNil() {
			return fmt.Errorf("unable to create a service token for the proxy. %s: %w", apiErr.Message, apiErr.Unwrap())
		}
		token = created
		entry.TokenSlug, entry.TokenExpiresAt = token.Slug, token.ExpiresAt
		minted = proxy.CleanupEntry{ConfigID: entry.ID, WorkplaceSlug: entry.WorkplaceSlug, Project: project, Config: config, TokenSlug: token.Slug}
		rec, err := keptForCleanup(minted, []byte(token.Token+"\n"))
		if err != nil {
			return err
		}
		state.Cleanup = append(state.Cleanup, rec)
		if err := proxy.SaveState(state); err != nil {
			_ = os.Remove(rec.TokenFile)
			return err
		}
		kept = &rec
		_, statErr := os.Stat(proxy.ConfigDir(entry.ID))
		madeDir = errors.Is(statErr, os.ErrNotExist)
		if err := proxy.WriteFileAtomic(proxy.ConfigTokenPath(entry.ID), []byte(token.Token+"\n")); err != nil {
			return err
		}
		policyUnbound := unbound
		if policyUnbound == "" {
			policyUnbound = state.DefaultUnbound
		}
		if policyUnbound == "" {
			policyUnbound = "deny"
		}
		policyPath := proxy.ConfigPolicyPath(entry.ID)
		if err := proxy.ScaffoldPolicyFile(policyPath, policyUnbound); err != nil {
			return err
		}
		if names, err := proxy.SourceForConfig(entry, localConfig).List(context.Background()); err != nil {
			utils.LogWarning(fmt.Sprintf("Unable to list the secrets of %s, so its policy file has no binding stubs yet: %v", entry.Label(), err))
		} else if _, err := proxy.MergeBindingStubs(policyPath, names); err != nil {
			return err
		}
		state.Configs = append(state.Configs, entry)
		state.Cleanup = withoutCleanup(state.Cleanup, minted.TokenSlug)
		if state.GlobalLink == "" {
			link, err := state.NewLink(entry.ID, "", now)
			if err != nil {
				return err
			}
			state.Links = append(state.Links, link)
			state.GlobalLink = link.ID
		}
		saved = state
		if err := proxy.SaveState(state); err != nil {
			return err
		}
		_ = os.Remove(rec.TokenFile)
		return nil
	})
	if err != nil {
		if madeDir {
			_ = os.RemoveAll(proxy.ConfigDir(entry.ID))
		}
		if token.Slug == "" {
			return nil, nil, err
		}
		return nil, nil, owner.revokeMinted(minted, token.Token, kept, tokenName, err)
	}
	added, _ := saved.FindConfig(entry.ID)
	return saved, added, nil
}

func alreadyAddedError(existing *proxy.ConfigEntry) error {
	return &configAddedError{Entry: *existing}
}

// configAddedError is addProxyConfig's error for a config that is already added, which
// may be under the name it had before a rename in Doppler.
type configAddedError struct {
	Entry proxy.ConfigEntry
}

func (e *configAddedError) Error() string {
	return fmt.Sprintf("%s is already added to the proxy as %s", e.Entry.Label(), e.Entry.ID)
}

func init() {
	proxyConfigsAddCmd.Flags().StringP("project", "p", "", "project (e.g. backend)")
	proxyConfigsAddCmd.Flags().StringP("config", "c", "", "config (e.g. dev)")
	proxyConfigsAddCmd.Flags().String("unbound", "", "what happens to a secret with no binding: deny or trust-first-use (default from proxy.yaml, else deny)")
	proxyConfigsCmd.AddCommand(proxyConfigsAddCmd)
	proxyConfigsCmd.AddCommand(proxyConfigsListCmd)
	proxyConfigsCmd.AddCommand(proxyConfigsNamesCmd)
	proxyCmd.AddCommand(proxyConfigsCmd)
}
