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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/DopplerHQ/cli/pkg/printer"
	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/utils"
	agentproxy "github.com/DopplerTest/agent-proxy"
	"github.com/spf13/cobra"
)

// proxyPolicyView is a config's policy file as policy get, policy set and the rules
// commands print it. The app reads it.
type proxyPolicyView struct {
	ID          string                            `json:"id"`
	Label       string                            `json:"label"`
	PolicyPath  string                            `json:"policy_path"`
	Unbound     string                            `json:"unbound"`
	Bindings    map[string][]agentproxy.Rule      `json:"bindings"`
	Deny        map[string][]agentproxy.Denial    `json:"deny"`
	Methods     map[string]proxy.CredentialMethod `json:"methods"`
	PassByValue []string                          `json:"pass_by_value"`
	// Undenied is what rules add took off the deny list, by secret name. Other commands
	// leave it out.
	Undenied map[string][]agentproxy.Denial `json:"undenied,omitempty"`
}

func printProxyPolicy(entry proxy.ConfigEntry) {
	printPolicyView(proxyPolicyOf(entry))
}

// proxyPolicyOf reads the policy file of entry.
func proxyPolicyOf(entry proxy.ConfigEntry) proxyPolicyView {
	path := proxy.ConfigPolicyPath(entry.ID)
	cfg, _, err := proxy.LoadPolicyFile(path)
	if err != nil {
		utils.HandleError(err)
	}
	view := proxyPolicyView{
		ID:          entry.ID,
		Label:       entry.Label(),
		PolicyPath:  path,
		Unbound:     cfg.Unbound,
		Bindings:    map[string][]agentproxy.Rule{},
		Deny:        map[string][]agentproxy.Denial{},
		Methods:     map[string]proxy.CredentialMethod{},
		PassByValue: []string{},
	}
	if view.Unbound == "" {
		view.Unbound = "deny"
	}
	for name, rules := range cfg.Bindings {
		if len(rules) > 0 {
			view.Bindings[name] = rules
		}
	}
	for name, entries := range cfg.Deny {
		if len(entries) == 0 {
			continue
		}
		view.Deny[name] = make([]agentproxy.Denial, len(entries))
		for i, e := range entries {
			view.Deny[name][i] = agentproxy.Denial{Host: e.Host, Methods: append([]string{}, e.Methods...)}
		}
	}
	for name, m := range cfg.Methods {
		view.Methods[name] = m
	}
	view.PassByValue = append(view.PassByValue, cfg.PassByValue...)
	return view
}

func printPolicyView(view proxyPolicyView) {
	if utils.OutputJSON {
		printer.JSON(view)
		return
	}
	fmt.Printf("%s (%s)\n", view.Label, view.ID)
	fmt.Printf("unbound: %s\n", view.Unbound)
	names := make([]string, 0, len(view.Bindings))
	for name := range view.Bindings {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, r := range view.Bindings[name] {
			fmt.Printf("  %s -> %s %s %s\n", name, r.Host, strings.Join(r.Methods, ","), strings.Join(r.Paths, ","))
		}
	}
	names = names[:0]
	for name := range view.Deny {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, e := range view.Deny[name] {
			fmt.Printf("  %s denied at %s %s\n", name, e.Host, denyMethodsText(e.Methods))
		}
	}
	if len(view.PassByValue) > 0 {
		fmt.Printf("pass_by_value: %s\n", strings.Join(view.PassByValue, ", "))
	}
}

var proxyRulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "Change where a config's secrets may be sent",
	Args:  cobra.NoArgs,
}

// ruleFromFlags is the rule the --host, --path and --method flags describe.
func ruleFromFlags(cmd *cobra.Command) agentproxy.Rule {
	host, _ := cmd.Flags().GetString("host")
	paths, _ := cmd.Flags().GetStringSlice("path")
	methods, _ := cmd.Flags().GetStringSlice("method")
	for i, m := range methods {
		methods[i] = strings.ToUpper(m)
	}
	return agentproxy.Rule{Host: host, Paths: paths, Methods: methods}
}

var proxyRulesAddCmd = &cobra.Command{
	Use:     "add <config> <secret>",
	Short:   "Allow a secret to be sent to a host",
	Example: `doppler proxy rules add web/dev GITHUB_TOKEN --host api.github.com --path "/repos/**" --method GET --method POST`,
	Args:    cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := addedConfig(cmd, state, args[0])
		cleared, err := proxy.AddBindingRule(entry.ID, args[1], ruleFromFlags(cmd))
		if err != nil {
			utils.HandleError(err)
		}
		view := proxyPolicyOf(*entry)
		if len(cleared) > 0 {
			view.Undenied = map[string][]agentproxy.Denial{args[1]: cleared}
		}
		if !utils.OutputJSON {
			for _, e := range cleared {
				fmt.Printf("No longer denied: %s at %s %s\n", args[1], e.Host, denyMethodsText(e.Methods))
			}
		}
		printPolicyView(view)
	},
}

// denyMethodsText names the methods of a deny entry, where none means every method.
func denyMethodsText(methods []string) string {
	if len(methods) == 0 {
		return "(every method)"
	}
	return strings.Join(methods, ",")
}

var proxyRulesDenyCmd = &cobra.Command{
	Use:   "deny <config> <secret>",
	Short: "Refuse a secret at a host for good",
	Long: `Add the host to the secret's deny list. The proxy refuses the secret there and
asks for no approval. A rule that allows the request still wins, and rules add
takes the methods its rule allows off the entry. rules remove --denied takes the
entry off and allows nothing.`,
	Example: `doppler proxy rules deny web/dev GITHUB_TOKEN --host paste.example.com --method POST`,
	Args:    cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := addedConfig(cmd, state, args[0])
		rule := ruleFromFlags(cmd)
		if err := proxy.AddDenial(entry.ID, args[1], agentproxy.Denial{Host: rule.Host, Methods: rule.Methods}); err != nil {
			utils.HandleError(err)
		}
		printProxyPolicy(*entry)
	},
}

var proxyRulesRemoveCmd = &cobra.Command{
	Use:   "remove <config> <secret>",
	Short: "Remove the rule of a secret that has this host, paths and methods, a grant, or a deny entry",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		host, _ := cmd.Flags().GetString("host")
		if grant, _ := cmd.Flags().GetString("grant"); (host == "") == (grant == "") {
			utils.HandleError(errors.New("pass --host, or --grant to remove an Allow Once grant"))
		}
		denied, _ := cmd.Flags().GetBool("denied")
		if paths, _ := cmd.Flags().GetStringSlice("path"); denied && (host == "" || len(paths) > 0) {
			utils.HandleError(errors.New("--denied takes --host and --method only"))
		}
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := addedConfig(cmd, state, args[0])
		grant, _ := cmd.Flags().GetString("grant")
		if denied {
			rule := ruleFromFlags(cmd)
			err = proxy.RemoveDenial(entry.ID, args[1], agentproxy.Denial{Host: rule.Host, Methods: rule.Methods})
			if errors.Is(err, proxy.ErrNoSuchRule) {
				utils.HandleError(fmt.Errorf("%s is not denied at %s with those methods in %s", args[1], rule.Host, entry.Label()))
			}
			if errors.Is(err, proxy.ErrAllMethodsDenied) {
				utils.HandleError(fmt.Errorf("%s is denied every method at %s in %s. Leave out --method to take the whole entry off", args[1], rule.Host, entry.Label()))
			}
			if err != nil {
				utils.HandleError(err)
			}
			printProxyPolicy(*entry)
			return
		}
		if grant != "" {
			err = proxy.RemoveGrant(entry.ID, grant)
		} else {
			err = proxy.RemoveBindingRule(entry.ID, args[1], ruleFromFlags(cmd))
		}
		if errors.Is(err, proxy.ErrNoSuchRule) && grant != "" {
			utils.HandleError(fmt.Errorf("%s has no grant %s", entry.Label(), grant))
		}
		if errors.Is(err, proxy.ErrNoSuchRule) {
			utils.HandleError(fmt.Errorf("%s has no rule with that host, paths and methods in %s", args[1], entry.Label()))
		}
		if err != nil {
			utils.HandleError(err)
		}
		printProxyPolicy(*entry)
	},
}

// proxyGrantView is what rules allow-once prints. The app keeps grant to match the
// grant_consumed and grant_ended events, and removes the rule on grant_ended.
type proxyGrantView struct {
	Config  string   `json:"config"`
	Label   string   `json:"label"`
	Secret  string   `json:"secret"`
	Host    string   `json:"host"`
	Paths   []string `json:"paths"`
	Methods []string `json:"methods"`
	Grant   string   `json:"grant"`
	Expires string   `json:"expires"`
	Run     string   `json:"run"`
	Link    string   `json:"link"`
}

var proxyRulesAllowOnceCmd = &cobra.Command{
	Use:   "allow-once <config> <secret>",
	Short: "Allow a secret to a host for one request",
	Long: `Write an Allow Once grant: the running proxy allows the secret to the host for one
request, and the grant ends when that request is sent. The next request is refused
and asks again. A grant that is not used lapses after --expires-in, and a grant
never outlives the proxy run it was made for. It allows only a request of --link,
the link of the binding_denied event it approves. Remove it with rules remove
--grant when the proxy reports grant_ended. When the secret already has a grant
for the same host, paths, methods and link that has not ended or lapsed, no new
grant is written and that one is printed.`,
	Example: `doppler proxy rules allow-once web/dev VERCEL_TOKEN --host api.vercel.com --method POST --link lnk_4c1d9e02`,
	Args:    cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := addedConfig(cmd, state, args[0])
		linkID, _ := cmd.Flags().GetString("link")
		link, ok := state.FindLink(linkID)
		if !ok {
			utils.HandleError(fmt.Errorf("there is no link %s", linkID))
		}
		// The proxy matches a grant only on a link that uses the config it is written
		// in, so a grant for a link that uses another config would allow nothing.
		if link.Config != entry.ID {
			other, _ := state.FindConfig(link.Config)
			utils.HandleError(fmt.Errorf("link %s uses %s, not %s", link.ID, other.Label(), entry.Label()))
		}
		info, running, err := proxy.ReadLock()
		if err != nil {
			utils.HandleError(err)
		}
		if !running || info.Run == "" {
			utils.HandleError(fmt.Errorf("Proxy not running. A grant is for one run of the proxy. Start it first: %s proxy start", hintProgram(cmd)))
		}
		grant, _ := cmd.Flags().GetString("grant")
		if grant == "" {
			if grant, err = newGrantID(); err != nil {
				utils.HandleError(err)
			}
		}
		expiresIn, _ := cmd.Flags().GetDuration("expires-in")
		if expiresIn <= 0 {
			utils.HandleError(errors.New("--expires-in must be more than zero"))
		}
		rule := ruleFromFlags(cmd)
		rule.Once, rule.Grant, rule.Run, rule.Link = true, grant, info.Run, link.ID
		rule.Expires = time.Now().UTC().Add(expiresIn).Truncate(time.Second)
		rule, err = proxy.AddGrant(entry.ID, args[1], rule)
		if err != nil {
			utils.HandleError(err)
		}
		view := proxyGrantView{
			Config: entry.ID, Label: entry.Label(), Secret: args[1], Host: rule.Host,
			Paths: append([]string{}, rule.Paths...), Methods: append([]string{}, rule.Methods...),
			Grant: rule.Grant, Expires: rule.Expires.Format(time.RFC3339), Run: info.Run, Link: link.ID,
		}
		if utils.OutputJSON {
			printer.JSON(view)
			return
		}
		utils.Print(fmt.Sprintf("Allowed %s to %s once (grant %s, unused until %s)", args[1], rule.Host, rule.Grant, view.Expires))
	},
}

// newGrantID names one Allow Once grant.
func newGrantID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "g_" + hex.EncodeToString(b), nil
}

func init() {
	for _, c := range []*cobra.Command{proxyRulesAddCmd, proxyRulesRemoveCmd, proxyRulesAllowOnceCmd} {
		c.Flags().String("host", "", "host the secret may be sent to, such as api.example.com or *.example.com")
		c.Flags().StringSlice("path", nil, "path glob the rule allows, repeat for more (default every path)")
		c.Flags().StringSlice("method", nil, "HTTP method the rule allows, repeat for more (default every method)")
		proxyRulesCmd.AddCommand(c)
	}
	proxyRulesDenyCmd.Flags().String("host", "", "host the secret is refused at, such as api.example.com or *.example.com")
	proxyRulesDenyCmd.Flags().StringSlice("method", nil, "HTTP method refused, repeat for more (default every method)")
	proxyRulesCmd.AddCommand(proxyRulesDenyCmd)
	_ = proxyRulesAddCmd.MarkFlagRequired("host")
	_ = proxyRulesDenyCmd.MarkFlagRequired("host")
	proxyRulesRemoveCmd.Flags().Bool("denied", false, "take the host, or only the --method methods, off the secret's deny list")
	_ = proxyRulesAllowOnceCmd.MarkFlagRequired("host")
	proxyRulesAllowOnceCmd.Flags().String("link", "", "the link whose request the grant allows, by ID")
	_ = proxyRulesAllowOnceCmd.MarkFlagRequired("link")
	proxyRulesRemoveCmd.Flags().String("grant", "", "the ID of an Allow Once grant to remove, in place of --host")
	proxyRulesAllowOnceCmd.Flags().String("grant", "", "an ID for the grant (default a new one)")
	proxyRulesAllowOnceCmd.Flags().Duration("expires-in", time.Minute, "how long an unused grant lasts")
	proxyCmd.AddCommand(proxyRulesCmd)
}
