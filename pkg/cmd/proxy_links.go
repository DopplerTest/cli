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
	"path/filepath"
	"time"

	"github.com/DopplerHQ/cli/pkg/printer"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	"github.com/spf13/cobra"
)

// proxyLinkDetailView is one link as links --json prints it, and as link and unlink
// print the link they made or removed. The app reads this shape, so a field is only
// ever added.
type proxyLinkDetailView struct {
	proxyLinkView
	Config string `json:"config"`
	Label  string `json:"label"`
}

func proxyLinkDetailViewOf(state *proxy.ProxyState, link proxy.LinkEntry) proxyLinkDetailView {
	view := proxyLinkDetailView{
		proxyLinkView: proxyLinkView{ID: link.ID, Dir: link.Dir, Global: link.ID == state.GlobalLink, CreatedAt: link.CreatedAt},
		Config:        link.Config,
	}
	if entry, ok := state.FindConfig(link.Config); ok {
		view.Label = entry.Label()
	}
	return view
}

var proxyLinkCmd = &cobra.Command{
	Use:   "link <config>",
	Short: "Link a directory to a config",
	Long: `Link a directory, the current one unless --dir names another, to a config added to
the proxy. proxy env and proxy run in that directory, or in any directory inside it
that has no link of its own, use this link. The config is a config ID or
<project>/<config>.

Each link has its own token and placeholders. Linking a directory that already has
a link replaces it with a new one, so processes started with the old link's
environment are refused. With --no-dir the link has no directory: use it with
--link, and pass its ID, which this prints.`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		noDir, _ := cmd.Flags().GetBool("no-dir")
		if noDir && cmd.Flags().Changed("dir") {
			utils.HandleError(errors.New("pass --dir or --no-dir, not both"))
		}
		dir := ""
		if !noDir {
			flag, _ := cmd.Flags().GetString("dir")
			var err error
			if dir, err = existingDirectory(flag); err != nil {
				utils.HandleError(err)
			}
		}
		var state *proxy.ProxyState
		var link proxy.LinkEntry
		var replaced *proxy.LinkEntry
		err := proxy.WithWriteLock(func() error {
			var err error
			if state, err = proxy.LoadState(); err != nil {
				return err
			}
			entry, err := state.ResolveConfig(args[0])
			if errors.Is(err, proxy.ErrConfigNotAdded) {
				return fmt.Errorf("%s has not been added to the proxy. Run: %s proxy configs add", args[0], hintProgram(cmd))
			}
			if err != nil {
				return err
			}
			now := time.Now().UTC().Format(time.RFC3339)
			if noDir {
				if link, err = state.NewLink(entry.ID, "", now); err != nil {
					return err
				}
				state.Links = append(state.Links, link)
			} else if link, replaced, err = state.LinkDirectory(entry.ID, dir, now); err != nil {
				return err
			}
			return proxy.SaveState(state)
		})
		if err != nil {
			utils.HandleError(err)
		}
		if replaced != nil {
			_ = os.RemoveAll(proxy.LinkDir(replaced.ID))
			utils.LogWarning(fmt.Sprintf("Replaced link %s of %s", replaced.ID, dir))
		}
		view := proxyLinkDetailViewOf(state, link)
		switch {
		case utils.OutputJSON:
			printer.JSON(view)
		case noDir:
			fmt.Println(link.ID)
		default:
			utils.Print(fmt.Sprintf("Linked %s to %s (link %s)", dir, view.Label, link.ID))
		}
	},
}

var proxyUnlinkCmd = &cobra.Command{
	Use:   "unlink",
	Short: "Remove a link",
	Long: `Remove the link of a directory, the current one unless --dir names another, or the
link --link names. Processes started with its environment are refused from then on.
The global link cannot be removed. Point it at another config with proxy use.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		linkID, _ := cmd.Flags().GetString("link")
		if linkID != "" && cmd.Flags().Changed("dir") {
			utils.HandleError(errors.New("pass --dir or --link, not both"))
		}
		dir := ""
		if linkID == "" {
			flag, _ := cmd.Flags().GetString("dir")
			var err error
			if dir, err = resolvedDirectory(flag); err != nil {
				utils.HandleError(err)
			}
		}
		var state *proxy.ProxyState
		var removed proxy.LinkEntry
		err := proxy.WithWriteLock(func() error {
			var err error
			if state, err = proxy.LoadState(); err != nil {
				return err
			}
			var link *proxy.LinkEntry
			var ok bool
			if linkID != "" {
				if link, ok = state.FindLink(linkID); !ok {
					return fmt.Errorf("there is no link %s", linkID)
				}
			} else if link, ok = state.LinkAt(dir); !ok {
				if outer, inside := state.LinkFor(dir); inside {
					return fmt.Errorf("%s has no link of its own. It uses the link of %s. Run: %s proxy unlink --dir %s", dir, outer.Dir, hintProgram(cmd), shellWord(outer.Dir))
				}
				return fmt.Errorf("%s has no link", dir)
			}
			if link.ID == state.GlobalLink {
				return fmt.Errorf("the global link cannot be removed. Run: %s proxy use <config> to point it at another config", hintProgram(cmd))
			}
			removed = *link
			state.RemoveLink(link.ID)
			return proxy.SaveState(state)
		})
		if err != nil {
			utils.HandleError(err)
		}
		_ = os.RemoveAll(proxy.LinkDir(removed.ID))
		view := proxyLinkDetailViewOf(state, removed)
		if utils.OutputJSON {
			printer.JSON(view)
			return
		}
		where := removed.Dir
		if where == "" {
			where = "no directory"
		}
		utils.Print(fmt.Sprintf("Removed link %s (%s)", removed.ID, where))
	},
}

var proxyLinksCmd = &cobra.Command{
	Use:   "links",
	Short: "List the links",
	Long: `List every link: the global link, the link of each linked directory, and the links
with no directory. The proxy serves all of them at once.`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		views := make([]proxyLinkDetailView, 0, len(state.Links))
		for _, link := range state.Links {
			views = append(views, proxyLinkDetailViewOf(state, link))
		}
		if utils.OutputJSON {
			printer.JSON(views)
			return
		}
		rows := make([][]string, 0, len(views))
		for _, v := range views {
			dir := v.Dir
			if v.Global {
				dir = "(global)"
			}
			rows = append(rows, []string{v.ID, dir, v.Label})
		}
		printer.Table([]string{"link", "directory", "config"}, rows, printer.TableOptions())
	},
}

// resolvedDirectory is flag, or the current directory when flag is empty, as an
// absolute path with symlinks resolved, the way links store it. For a folder that no
// longer exists, the deepest part that does is resolved, so a link to a deleted folder
// under a symlink is still found.
func resolvedDirectory(flag string) (string, error) {
	dir := flag
	if dir == "" {
		var err error
		if dir, err = os.Getwd(); err != nil {
			return "", err
		}
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	for existing, missing := dir, ""; ; {
		if resolved, err := filepath.EvalSymlinks(existing); err == nil {
			return filepath.Join(resolved, missing), nil
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return dir, nil
		}
		missing = filepath.Join(filepath.Base(existing), missing)
		existing = parent
	}
}

// existingDirectory is resolvedDirectory for a directory that must exist.
func existingDirectory(flag string) (string, error) {
	dir, err := resolvedDirectory(flag)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s is not a directory", dir)
	}
	return dir, nil
}

func init() {
	proxyLinkCmd.Flags().String("dir", "", "the directory to link (default the current directory)")
	proxyLinkCmd.Flags().Bool("no-dir", false, "make a link with no directory")
	proxyCmd.AddCommand(proxyLinkCmd)
	proxyUnlinkCmd.Flags().String("dir", "", "the directory whose link to remove (default the current directory)")
	proxyUnlinkCmd.Flags().String("link", "", "the link to remove, by ID")
	proxyCmd.AddCommand(proxyUnlinkCmd)
	proxyCmd.AddCommand(proxyLinksCmd)
}
