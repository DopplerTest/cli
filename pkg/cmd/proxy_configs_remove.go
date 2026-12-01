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
	"slices"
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

// proxyLogin is the user's login and the workplace it belongs to, for the commands
// that create or revoke service tokens.
type proxyLogin struct {
	options   models.ScopedOptions
	workplace string
}

func requireProxyLogin(cmd *cobra.Command) proxyLogin {
	options := configuration.LocalConfig(cmd)
	utils.RequireValue("token", options.Token.Value)
	actor, apiErr := http.GetActorInfo(options.APIHost.Value, utils.GetBool(options.VerifyTLS.Value, true), options.Token.Value)
	if !apiErr.IsNil() {
		utils.HandleError(apiErr.Unwrap(), apiErr.Message)
	}
	return proxyLogin{options: options, workplace: actor.Workplace.Slug}
}

// errOtherWorkplace is a revoke that waits for a login in the token's workplace.
var errOtherWorkplace = errors.New("the token belongs to another workplace than your login")

// revoke revokes a service token as D22 says. In the login's own workplace it deletes
// the token by its slug, which sends no email. A token from another workplace is
// revoked with the token itself only when byToken is set, since that emails every user
// who can manage service tokens on its config.
func (l proxyLogin) revoke(rec proxy.CleanupEntry, byToken bool) error {
	host, verifyTLS := l.options.APIHost.Value, utils.GetBool(l.options.VerifyTLS.Value, true)
	if rec.WorkplaceSlug == l.workplace {
		if apiErr := http.DeleteConfigServiceToken(host, verifyTLS, l.options.Token.Value, rec.Project, rec.Config, rec.TokenSlug, ""); !apiErr.IsNil() {
			return fmt.Errorf("%s: %w", apiErr.Message, apiErr.Unwrap())
		}
		return nil
	}
	if !byToken || rec.TokenFile == "" {
		return errOtherWorkplace
	}
	token, err := os.ReadFile(rec.TokenFile)
	if err != nil {
		return err
	}
	if apiErr := http.RevokeIdentityAuthToken(host, verifyTLS, strings.TrimSpace(string(token))); !apiErr.IsNil() {
		return fmt.Errorf("%s: %w", apiErr.Message, apiErr.Unwrap())
	}
	return nil
}

// retryCleanup revokes the cleanup records of the login's workplace, and with byToken
// those of every other workplace too, and drops each one that is revoked.
func (l proxyLogin) retryCleanup(byToken bool) {
	state, err := proxy.LoadState()
	if err != nil {
		return
	}
	var revoked []string
	for _, rec := range state.Cleanup {
		if rec.WorkplaceSlug != l.workplace && !byToken {
			continue
		}
		if err := l.revoke(rec, byToken); err != nil {
			utils.LogDebug(fmt.Sprintf("Unable to revoke the service token %s of %s/%s: %v", rec.TokenSlug, rec.Project, rec.Config, err))
			continue
		}
		revoked = append(revoked, rec.TokenSlug)
	}
	if len(revoked) == 0 {
		return
	}
	err = proxy.WithWriteLock(func() error {
		state, err := proxy.LoadState()
		if err != nil {
			return err
		}
		state.Cleanup = slices.DeleteFunc(state.Cleanup, func(rec proxy.CleanupEntry) bool {
			if !slices.Contains(revoked, rec.TokenSlug) {
				return false
			}
			if rec.TokenFile != "" {
				_ = os.Remove(rec.TokenFile)
			}
			return true
		})
		return proxy.SaveState(state)
	})
	if err != nil {
		utils.LogDebugError(err)
	}
}

// cleanupFor is the cleanup record of entry's current service token.
func cleanupFor(entry proxy.ConfigEntry) proxy.CleanupEntry {
	return proxy.CleanupEntry{
		ConfigID:      entry.ID,
		WorkplaceSlug: entry.WorkplaceSlug,
		Project:       entry.Project,
		Config:        entry.Config,
		TokenSlug:     entry.TokenSlug,
	}
}

// proxyRemovedView is what configs remove prints. Links is empty, since the config has
// no link once it is removed, and RemovedLinks are the links that went with it.
type proxyRemovedView struct {
	proxyConfigView
	TokenRevoked bool            `json:"token_revoked"`
	RemovedLinks []proxyLinkView `json:"removed_links"`
}

var proxyConfigsRemoveCmd = &cobra.Command{
	Use:   "remove <config>",
	Short: "Remove a config from the proxy and revoke its service token",
	Long: `Remove a config from the proxy, with its links and its files, and revoke its
service token. It lists each link it removes. A token from your login's workplace
is deleted by its ID. A token from another workplace is kept for revoking once you
log in to that workplace, unless --revoke-by-token revokes it now, with every token
kept that way before, which emails every user who can manage service tokens on
those configs. The global link's config can only be removed while no other config
is added: run proxy use first.`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		byToken, _ := cmd.Flags().GetBool("revoke-by-token")
		login := requireProxyLogin(cmd)
		login.retryCleanup(byToken)

		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := *addedConfig(cmd, state, args[0])
		if err := refuseRemovingTheServedConfig(cmd, state, entry); err != nil {
			utils.HandleError(err)
		}

		view := proxyRemovedView{proxyConfigView: proxyConfigViewOf(state, entry)}
		view.Links = []proxyLinkView{}
		view.RemovedLinks = []proxyLinkView{}
		var revokeErr error
		err = proxy.WithWriteLock(func() error {
			state, err := proxy.LoadState()
			if err != nil {
				return err
			}
			current, err := state.ResolveConfig(entry.ID)
			if err != nil {
				return err
			}
			if err := refuseRemovingTheServedConfig(cmd, state, *current); err != nil {
				return err
			}
			// The token is revoked only once the config is sure to go, so a refusal
			// here never leaves a served config with a revoked token.
			rec := cleanupFor(*current)
			rec.TokenFile = proxy.ConfigTokenPath(entry.ID)
			revokeErr = login.revoke(rec, byToken)
			view.TokenRevoked = revokeErr == nil
			if revokeErr != nil {
				kept := cleanupFor(*current)
				kept.TokenFile = proxy.CleanupTokenPath(kept.TokenSlug)
				token, err := os.ReadFile(proxy.ConfigTokenPath(entry.ID))
				if err != nil {
					return err
				}
				if err := proxy.WriteFileAtomic(kept.TokenFile, token); err != nil {
					return err
				}
				state.Cleanup = append(state.Cleanup, kept)
			}
			for _, link := range state.LinksFor(entry.ID) {
				view.RemovedLinks = append(view.RemovedLinks, proxyLinkViewOf(state, link))
				_ = os.RemoveAll(proxy.LinkDir(link.ID))
				if link.ID == state.GlobalLink {
					state.GlobalLink = ""
				}
			}
			state.Links = slices.DeleteFunc(state.Links, func(l proxy.LinkEntry) bool { return l.Config == entry.ID })
			state.Configs = slices.DeleteFunc(state.Configs, func(c proxy.ConfigEntry) bool { return c.ID == entry.ID })
			if err := proxy.SaveState(state); err != nil {
				return err
			}
			return os.RemoveAll(proxy.ConfigDir(entry.ID))
		})
		if err != nil {
			utils.HandleError(err)
		}
		switch {
		case revokeErr == nil:
		case errors.Is(revokeErr, errOtherWorkplace):
			utils.LogWarning(fmt.Sprintf("The service token of %s is from workplace %s, so it is kept to revoke once you log in there. Pass --revoke-by-token to revoke it now.", entry.Label(), entry.WorkplaceName))
		default:
			utils.LogWarning(fmt.Sprintf("The service token of %s could not be revoked (%v). It is kept to try again.", entry.Label(), revokeErr))
		}
		if utils.OutputJSON {
			printer.JSON(view)
			return
		}
		utils.Print(fmt.Sprintf("Removed %s (%s)", entry.Label(), entry.ID))
		for _, link := range view.RemovedLinks {
			where := link.Dir
			switch {
			case link.Global:
				where = "the global link"
			case where == "":
				where = "no directory"
			}
			utils.Print(fmt.Sprintf("Removed link %s (%s)", link.ID, where))
		}
	},
}

var proxyConfigsRotateCmd = &cobra.Command{
	Use:   "rotate <config>",
	Short: "Give a config a new service token and revoke the old one",
	Long: `Create a new read-only service token for a config, put it in place, and revoke the
old one. A running proxy reads with the new token from its next refresh. Only a
config from your login's workplace can be rotated.`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		login := requireProxyLogin(cmd)
		login.retryCleanup(false)
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := *addedConfig(cmd, state, args[0])
		if entry.WorkplaceSlug != login.workplace {
			utils.HandleError(fmt.Errorf("%s is from workplace %s, and you are logged in to another. Log in to %s to rotate it", entry.Label(), entry.WorkplaceName, entry.WorkplaceName))
		}

		host, verifyTLS := login.options.APIHost.Value, utils.GetBool(login.options.VerifyTLS.Value, true)
		hostname, _ := os.Hostname()
		tokenName := fmt.Sprintf("agent-proxy %s/%s (%s)", entry.Project, entry.Config, hostname)
		token, apiErr := http.CreateConfigServiceToken(host, verifyTLS, login.options.Token.Value, entry.Project, entry.Config, tokenName, time.Time{}, "read")
		if !apiErr.IsNil() {
			utils.HandleError(apiErr.Unwrap(), "unable to create a service token for the proxy. "+apiErr.Message)
		}
		old := cleanupFor(entry)
		var rotated *proxy.ProxyState
		err = proxy.WithWriteLock(func() error {
			state, err := proxy.LoadState()
			if err != nil {
				return err
			}
			current, err := state.ResolveConfig(entry.ID)
			if err != nil {
				return err
			}
			old = cleanupFor(*current)
			tokenPath := proxy.ConfigTokenPath(entry.ID)
			previous, err := os.ReadFile(tokenPath)
			if err != nil {
				return err
			}
			if err := proxy.WriteFileAtomic(tokenPath, []byte(token.Token+"\n")); err != nil {
				return err
			}
			current.TokenSlug, current.TokenName, current.TokenExpiresAt = token.Slug, tokenName, token.ExpiresAt
			rotated = state
			if err := proxy.SaveState(state); err != nil {
				// proxy.yaml still names the old token, so its file goes back too.
				_ = proxy.WriteFileAtomic(tokenPath, previous)
				return err
			}
			return nil
		})
		if err != nil {
			unused := proxy.CleanupEntry{WorkplaceSlug: login.workplace, Project: entry.Project, Config: entry.Config, TokenSlug: token.Slug}
			if revokeErr := login.revoke(unused, false); revokeErr != nil {
				err = fmt.Errorf("%w. The new service token %q could not be revoked, so delete it in Doppler", err, tokenName)
			}
			utils.HandleError(err)
		}
		if err := login.revoke(old, false); err != nil {
			utils.LogWarning(fmt.Sprintf("The old service token of %s could not be revoked (%v). It is kept to try again.", entry.Label(), err))
			keepErr := proxy.WithWriteLock(func() error {
				state, err := proxy.LoadState()
				if err != nil {
					return err
				}
				state.Cleanup = append(state.Cleanup, old)
				rotated = state
				return proxy.SaveState(state)
			})
			if keepErr != nil {
				utils.HandleError(keepErr)
			}
		}
		current, _ := rotated.FindConfig(entry.ID)
		if utils.OutputJSON {
			printer.JSON(proxyConfigViewOf(rotated, *current))
			return
		}
		utils.Print(fmt.Sprintf("Rotated the service token of %s", entry.Label()))
	},
}

// refuseRemovingTheServedConfig refuses to remove the global link's config while
// another config could take its place, so the link is moved on purpose.
func refuseRemovingTheServedConfig(cmd *cobra.Command, state *proxy.ProxyState, entry proxy.ConfigEntry) error {
	global, ok := state.FindLink(state.GlobalLink)
	if !ok || global.Config != entry.ID || len(state.Configs) < 2 {
		return nil
	}
	return fmt.Errorf("the global link uses %s. Run: %s proxy use <another config>, then remove it", entry.Label(), hintProgram(cmd))
}

func init() {
	proxyConfigsRemoveCmd.Flags().Bool("revoke-by-token", false, "revoke tokens from other workplaces now, which emails those configs' token managers")
	proxyConfigsCmd.AddCommand(proxyConfigsRemoveCmd)
	proxyConfigsCmd.AddCommand(proxyConfigsRotateCmd)
}
