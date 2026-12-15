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
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

// errTokenInUse is a revoke refused because an added config may still read with the
// token.
var errTokenInUse = errors.New("an added config may still read with the token")

// inUse reports whether an added config may still read with rec's token, and says so
// whenever it cannot tell. rotate writes the new token file before the save that names
// the new token, so a rotate that stops in between leaves the record of a token that
// the config's file holds. A record with no token copy is written only by the save that
// follows the file write which replaced its token, so its token is in no file unless
// proxy.yaml still names its slug.
//
// The check runs under the write lock, so it never sees a rotate part way, such as a
// token file that holds the new token before a failed save puts the old one back. Once
// the check finds a token unused, no later write puts it back in a file, since add and
// rotate write only a token they just minted, or the one the file held when they
// started.
func inUse(rec proxy.CleanupEntry) bool {
	busy := true
	_ = proxy.WithWriteLock(func() error {
		busy = inUseLocked(rec)
		return nil
	})
	return busy
}

func inUseLocked(rec proxy.CleanupEntry) bool {
	state, err := proxy.LoadState()
	if err != nil {
		return true
	}
	entry, ok := state.FindConfig(rec.ConfigID)
	if !ok {
		return false
	}
	if entry.TokenSlug == rec.TokenSlug {
		return true
	}
	if rec.TokenFile == "" {
		return false
	}
	kept, err := os.ReadFile(rec.TokenFile)
	if err != nil {
		return true
	}
	current, err := os.ReadFile(proxy.ConfigTokenPath(rec.ConfigID))
	return err != nil || strings.TrimSpace(string(current)) == strings.TrimSpace(string(kept))
}

// revoke revokes a service token as D22 says, unless an added config may still read
// with it.
func (l proxyLogin) revoke(rec proxy.CleanupEntry, byToken bool) error {
	if inUse(rec) {
		return errTokenInUse
	}
	return l.revokeUnused(rec, byToken)
}

// revokeUnused revokes a service token that no config reads with. In the login's own
// workplace it deletes the token by its slug, which sends no email. A token from
// another workplace is revoked with the token itself only when byToken is set, since
// that emails every user who can manage service tokens on its config.
func (l proxyLogin) revokeUnused(rec proxy.CleanupEntry, byToken bool) error {
	host, verifyTLS := l.options.APIHost.Value, utils.GetBool(l.options.VerifyTLS.Value, true)
	if rec.WorkplaceSlug == l.workplace {
		// The record has the names the config had when the record was made. The token
		// reads the names it has now, so a rename in Doppler does not stop the revoke.
		project, config := rec.Project, rec.Config
		if token, err := os.ReadFile(rec.TokenFile); rec.TokenFile != "" && err == nil {
			info, err := currentNames(host, verifyTLS, token, rec.ConfigID)
			if errors.Is(err, errTokenGone) {
				// The copy is the token the record's slug names, and Doppler no longer
				// accepts it, so it is revoked already.
				return nil
			}
			if err == nil {
				project, config = info.Project, info.Name
			}
		}
		if apiErr := http.DeleteConfigServiceToken(host, verifyTLS, l.options.Token.Value, project, config, rec.TokenSlug, ""); !apiErr.IsNil() {
			if l.tokenGone(apiErr, rec, project, config) {
				return nil
			}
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

// tokenGone reports whether a failed slug delete of a record with no usable token copy
// means the token no longer exists, as when an earlier revoke succeeded and the save
// that drops its record did not. Doppler answers 400 when the named config has no token
// with that slug, which is also its answer for a token of another config, so it counts
// only when project and config still name the record's config. A config that no longer
// exists gets a 404, which never counts.
func (l proxyLogin) tokenGone(apiErr http.Error, rec proxy.CleanupEntry, project, config string) bool {
	if apiErr.Code != 400 || rec.ConfigID == "" {
		return false
	}
	info, infoErr := http.GetConfig(l.options.APIHost.Value, utils.GetBool(l.options.VerifyTLS.Value, true), l.options.Token.Value, project, config)
	return infoErr.IsNil() && info.Slug == rec.ConfigID
}

// errTokenGone is Doppler's 401 for a token it does not accept, which it gives only
// for a token that does not exist or has expired.
var errTokenGone = errors.New("Doppler no longer accepts the token")

// configOfToken is the config a service token reads, under the names it has in Doppler
// now. A service token can read only its own config, so no name is sent.
func configOfToken(host string, verifyTLS bool, token string) (models.ConfigInfo, error) {
	info, apiErr := http.GetConfig(host, verifyTLS, token, "", "")
	if apiErr.Code == 401 {
		return models.ConfigInfo{}, errTokenGone
	}
	if !apiErr.IsNil() {
		return models.ConfigInfo{}, fmt.Errorf("%s: %w", apiErr.Message, apiErr.Unwrap())
	}
	if info.Slug == "" {
		return models.ConfigInfo{}, errors.New("Doppler returned no config ID")
	}
	return info, nil
}

// currentNames is configID as Doppler names it now, read with token, a service token
// of that config. It fails when the token cannot read it or reads another config, and
// with errTokenGone when Doppler no longer accepts the token.
func currentNames(host string, verifyTLS bool, token []byte, configID string) (models.ConfigInfo, error) {
	if len(token) == 0 {
		return models.ConfigInfo{}, errors.New("no token")
	}
	info, err := configOfToken(host, verifyTLS, strings.TrimSpace(string(token)))
	if err != nil {
		return models.ConfigInfo{}, err
	}
	if info.Slug != configID {
		return models.ConfigInfo{}, fmt.Errorf("the token reads config %s and not %s", info.Slug, configID)
	}
	return info, nil
}

// retryCleanup revokes the cleanup records of the login's workplace, and with byToken
// those of every other workplace too, and drops each one that is revoked. It reads the
// records under the write lock, so it never sees the record of a token that another
// command has minted and is still putting in place.
func (l proxyLogin) retryCleanup(byToken bool) {
	var state *proxy.ProxyState
	err := proxy.WithWriteLock(func() error {
		var err error
		if state, err = proxy.LoadState(); err != nil {
			return err
		}
		removeUnkeptCopies(state)
		return nil
	})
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
	if err := dropCleanup(revoked...); err != nil {
		utils.LogDebugError(err)
	}
}

// dropCleanup drops the cleanup records of tokens that are revoked, with their token
// files.
func dropCleanup(tokenSlugs ...string) error {
	if len(tokenSlugs) == 0 {
		return nil
	}
	return proxy.WithWriteLock(func() error {
		state, err := proxy.LoadState()
		if err != nil {
			return err
		}
		var dropped []proxy.CleanupEntry
		state.Cleanup = slices.DeleteFunc(state.Cleanup, func(rec proxy.CleanupEntry) bool {
			if !slices.Contains(tokenSlugs, rec.TokenSlug) {
				return false
			}
			dropped = append(dropped, rec)
			return true
		})
		// The copies go only once no saved record points at them, so a failed save
		// leaves each record with its copy.
		if err := proxy.SaveState(state); err != nil {
			return err
		}
		removeCopies(dropped)
		return nil
	})
}

// revokeKept revokes a token that has a cleanup record, and drops the record once the
// revoke succeeds.
func (l proxyLogin) revokeKept(rec proxy.CleanupEntry, byToken bool) error {
	if err := l.revoke(rec, byToken); err != nil {
		return err
	}
	if err := dropCleanup(rec.TokenSlug); err != nil {
		utils.LogDebugError(err)
	}
	return nil
}

// revokeMinted revokes a token minted for a change that failed with cause. kept is the
// cleanup record of the token when one was saved, and the revoke keeps it when it
// fails. A token with no record yet is in no config's file, and when its revoke fails
// a record is saved to try again.
func (l proxyLogin) revokeMinted(minted proxy.CleanupEntry, token string, kept *proxy.CleanupEntry, tokenName string, cause error) error {
	if kept != nil {
		if err := l.revokeKept(*kept, false); err != nil {
			return fmt.Errorf("%w. The service token %q could not be revoked (%v). It is kept to try again", cause, tokenName, err)
		}
		return cause
	}
	err := l.revokeUnused(minted, false)
	if err == nil {
		return cause
	}
	keepErr := proxy.WithWriteLock(func() error {
		state, err := proxy.LoadState()
		if err != nil {
			return err
		}
		rec, err := keptForCleanup(minted, []byte(token+"\n"))
		if err != nil {
			return err
		}
		state.Cleanup = append(state.Cleanup, rec)
		if err := proxy.SaveState(state); err != nil {
			_ = os.Remove(rec.TokenFile)
			return err
		}
		return nil
	})
	if keepErr != nil {
		return fmt.Errorf("%w. The service token %q could not be revoked, so delete it in Doppler: %v", cause, tokenName, err)
	}
	return fmt.Errorf("%w. The service token %q could not be revoked (%v). It is kept to try again", cause, tokenName, err)
}

// keptForCleanup is rec with a copy of its token, which a revoke from outside the
// token's workplace needs. token must be the token that rec's slug names.
func keptForCleanup(rec proxy.CleanupEntry, token []byte) (proxy.CleanupEntry, error) {
	if !proxy.ValidSlug(rec.TokenSlug) {
		return rec, fmt.Errorf("Doppler returned the slug %q for the service token, which is not a valid token slug", rec.TokenSlug)
	}
	kept := rec
	kept.TokenFile = proxy.CleanupTokenPath(rec.TokenSlug)
	return kept, proxy.WriteFileAtomic(kept.TokenFile, token)
}

// recordsOf are the cleanup records of configID's tokens. Once the config reads with
// none of them, as after a rotate or a remove, each is revoked, including one that an
// interrupted rotate left.
func recordsOf(state *proxy.ProxyState, configID string) []proxy.CleanupEntry {
	return slices.DeleteFunc(slices.Clone(state.Cleanup), func(rec proxy.CleanupEntry) bool { return rec.ConfigID != configID })
}

// removeCopies removes the token copies of records that were not saved.
func removeCopies(records []proxy.CleanupEntry) {
	for _, rec := range records {
		if rec.TokenFile != "" {
			_ = os.Remove(rec.TokenFile)
		}
	}
}

// removeUnkeptCopies removes each token copy in the cleanup folder that no record of
// state keeps, as a command that stopped between writing a copy and saving or dropping
// its record leaves. Callers hold the write lock, under which every copy is written
// and saved.
func removeUnkeptCopies(state *proxy.ProxyState) {
	dir := filepath.Join(proxy.Root(), "cleanup")
	files, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, file := range files {
		path := filepath.Join(dir, file.Name())
		if !slices.ContainsFunc(state.Cleanup, func(rec proxy.CleanupEntry) bool { return rec.TokenFile == path }) {
			_ = os.Remove(path)
		}
	}
}

// heldToken is what a config's token file holds, with the slug Doppler gives that
// token. slug is empty when the file or Doppler could not be read.
type heldToken struct {
	token []byte
	slug  string
}

// heldToken reads configID's token file and asks Doppler which token it is. Callers
// read it before they take the write lock, and recordsFor checks it under the lock.
func (l proxyLogin) heldToken(configID string) heldToken {
	token, err := os.ReadFile(proxy.ConfigTokenPath(configID))
	if err != nil {
		return heldToken{}
	}
	actor, apiErr := http.GetActorInfo(l.options.APIHost.Value, utils.GetBool(l.options.VerifyTLS.Value, true), strings.TrimSpace(string(token)))
	if !apiErr.IsNil() {
		return heldToken{token: token}
	}
	return heldToken{token: token, slug: actor.Slug}
}

// recordsFor are the cleanup records that keep entry's token once the config stops
// using it. A record gets a copy of a token only when Doppler gave that token the
// record's slug, so a revoke by the copy never stands in for another token. When the
// file holds a token other than the one proxy.yaml names, as an interrupted rotate
// leaves it, that token gets a record of its own unless one keeps it already.
func recordsFor(state *proxy.ProxyState, entry proxy.ConfigEntry, held heldToken) ([]proxy.CleanupEntry, error) {
	rec := cleanupFor(entry)
	current, err := os.ReadFile(proxy.ConfigTokenPath(entry.ID))
	if err != nil || held.slug == "" || !bytes.Equal(current, held.token) {
		return []proxy.CleanupEntry{rec}, nil
	}
	if held.slug == entry.TokenSlug {
		kept, err := keptForCleanup(rec, current)
		return []proxy.CleanupEntry{kept}, err
	}
	records := []proxy.CleanupEntry{rec}
	if slices.ContainsFunc(state.Cleanup, func(c proxy.CleanupEntry) bool { return c.TokenSlug == held.slug }) {
		return records, nil
	}
	other := rec
	other.TokenSlug = held.slug
	kept, err := keptForCleanup(other, current)
	return append(records, kept), err
}

// withoutCleanup is records without the record of tokenSlug.
func withoutCleanup(records []proxy.CleanupEntry, tokenSlug string) []proxy.CleanupEntry {
	return slices.DeleteFunc(records, func(rec proxy.CleanupEntry) bool { return rec.TokenSlug == tokenSlug })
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

// proxyRotatedView is what configs rotate prints. TokenRevoked is false when the new
// token is in place and the old one could not be revoked, so it is kept to try again.
type proxyRotatedView struct {
	proxyConfigView
	TokenRevoked bool `json:"token_revoked"`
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
		held := login.heldToken(entry.ID)
		var kept, toRevoke []proxy.CleanupEntry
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
			// The token is used by nothing once the config goes, so the save that removes
			// the config keeps a cleanup record of it, and the token is revoked after.
			if kept, err = recordsFor(state, *current, held); err != nil {
				removeCopies(kept)
				return err
			}
			state.Cleanup = append(state.Cleanup, kept...)
			toRevoke = recordsOf(state, entry.ID)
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
				removeCopies(kept)
				return err
			}
			return os.RemoveAll(proxy.ConfigDir(entry.ID))
		})
		if err != nil {
			utils.HandleError(err)
		}
		var revokeErr error
		for _, rec := range toRevoke {
			if err := login.revokeKept(rec, byToken); err != nil && revokeErr == nil {
				revokeErr = err
			}
		}
		view.TokenRevoked = revokeErr == nil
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
		held := login.heldToken(entry.ID)
		// The stored names are the ones the config had when it was added, and another
		// config may have them now. The config's own token reads the names it has now.
		project, config := entry.Project, entry.Config
		if info, err := currentNames(host, verifyTLS, held.token, entry.ID); err == nil {
			project, config = info.Project, info.Name
		}
		hostname, _ := os.Hostname()
		tokenName := fmt.Sprintf("agent-proxy %s/%s (%s)", project, config, hostname)
		var token models.ConfigServiceToken
		var minted proxy.CleanupEntry
		var keptMinted *proxy.CleanupEntry
		var olds, toRevoke []proxy.CleanupEntry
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
			if current.TokenSlug != entry.TokenSlug {
				return fmt.Errorf("the service token of %s changed while it was rotated", entry.Label())
			}
			// The token is minted under the lock, right before the save that records it,
			// so a rotate stopped while it waits for the lock leaves no token behind.
			created, apiErr := http.CreateConfigServiceToken(host, verifyTLS, login.options.Token.Value, project, config, tokenName, time.Time{}, "read")
			if !apiErr.IsNil() {
				return fmt.Errorf("unable to create a service token for the proxy. %s: %w", apiErr.Message, apiErr.Unwrap())
			}
			token = created
			minted = proxy.CleanupEntry{ConfigID: entry.ID, WorkplaceSlug: login.workplace, Project: project, Config: config, TokenSlug: token.Slug}
			// The new token is used by nothing until it is in place, so a cleanup record
			// keeps it first.
			rec, err := keptForCleanup(minted, []byte(token.Token+"\n"))
			if err != nil {
				return err
			}
			state.Cleanup = append(state.Cleanup, rec)
			if err := proxy.SaveState(state); err != nil {
				_ = os.Remove(rec.TokenFile)
				return err
			}
			keptMinted = &rec
			// A token for another config would serve that config's secrets under this
			// config's policy. The check runs under the lock, after the record is saved,
			// so no retry revokes the token while it is checked and no crash leaves it
			// untracked.
			info, err := configOfToken(host, verifyTLS, token.Token)
			if err != nil {
				return fmt.Errorf("unable to check which config the new service token reads, so it is not used: %w", err)
			}
			if info.Slug != entry.ID {
				// The record names the config the token reads, so its revoke and the
				// check that the token is gone look at that config.
				other := rec
				other.ConfigID, other.Project, other.Config = info.Slug, info.Project, info.Name
				state.Cleanup = append(withoutCleanup(state.Cleanup, rec.TokenSlug), other)
				if err := proxy.SaveState(state); err == nil {
					keptMinted = &other
				}
				return fmt.Errorf("the new service token reads %s/%s (%s) and not %s (%s), so it is not used", info.Project, info.Name, info.Slug, entry.Label(), entry.ID)
			}
			tokenPath := proxy.ConfigTokenPath(entry.ID)
			previous, err := os.ReadFile(tokenPath)
			if err != nil {
				return err
			}
			// The old token is used by nothing once the new one is in place, so the same
			// save keeps a cleanup record of it, and it is revoked after.
			if olds, err = recordsFor(state, *current, held); err != nil {
				removeCopies(olds)
				return err
			}
			if err := proxy.WriteFileAtomic(tokenPath, []byte(token.Token+"\n")); err != nil {
				removeCopies(olds)
				return err
			}
			current.TokenSlug, current.TokenName, current.TokenExpiresAt = token.Slug, tokenName, token.ExpiresAt
			state.Cleanup = append(withoutCleanup(state.Cleanup, minted.TokenSlug), olds...)
			toRevoke = recordsOf(state, entry.ID)
			rotated = state
			if err := proxy.SaveState(state); err != nil {
				// proxy.yaml still names the old token, so its file goes back too.
				_ = proxy.WriteFileAtomic(tokenPath, previous)
				removeCopies(olds)
				return err
			}
			_ = os.Remove(rec.TokenFile)
			return nil
		})
		if err != nil && token.Slug == "" {
			utils.HandleError(err)
		}
		if err != nil {
			utils.HandleError(login.revokeMinted(minted, token.Token, keptMinted, tokenName, err))
		}
		revoked := true
		for _, old := range toRevoke {
			if err := login.revokeKept(old, false); err != nil {
				revoked = false
				utils.LogWarning(fmt.Sprintf("The old service token of %s could not be revoked (%v). It is kept to try again.", entry.Label(), err))
			}
		}
		current, _ := rotated.FindConfig(entry.ID)
		if utils.OutputJSON {
			printer.JSON(proxyRotatedView{proxyConfigView: proxyConfigViewOf(rotated, *current), TokenRevoked: revoked})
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
