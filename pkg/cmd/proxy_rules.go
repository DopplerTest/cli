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
	"sort"
	"strings"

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
	Methods     map[string]proxy.CredentialMethod `json:"methods"`
	PassByValue []string                          `json:"pass_by_value"`
}

func printProxyPolicy(entry proxy.ConfigEntry) {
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
	for name, m := range cfg.Methods {
		view.Methods[name] = m
	}
	view.PassByValue = append(view.PassByValue, cfg.PassByValue...)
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
		if err := proxy.AddBindingRule(entry.ID, args[1], ruleFromFlags(cmd)); err != nil {
			utils.HandleError(err)
		}
		printProxyPolicy(*entry)
	},
}

var proxyRulesRemoveCmd = &cobra.Command{
	Use:   "remove <config> <secret>",
	Short: "Remove the rule of a secret that has this host, paths and methods",
	Args:  cobra.ExactArgs(2),
	Run: func(cmd *cobra.Command, args []string) {
		state, err := proxy.LoadState()
		if err != nil {
			utils.HandleError(err)
		}
		entry := addedConfig(cmd, state, args[0])
		err = proxy.RemoveBindingRule(entry.ID, args[1], ruleFromFlags(cmd))
		if errors.Is(err, proxy.ErrNoSuchRule) {
			utils.HandleError(fmt.Errorf("%s has no rule with that host, paths and methods in %s", args[1], entry.Label()))
		}
		if err != nil {
			utils.HandleError(err)
		}
		printProxyPolicy(*entry)
	},
}

func init() {
	for _, c := range []*cobra.Command{proxyRulesAddCmd, proxyRulesRemoveCmd} {
		c.Flags().String("host", "", "host the secret may be sent to, such as api.example.com or *.example.com")
		c.Flags().StringSlice("path", nil, "path glob the rule allows, repeat for more (default every path)")
		c.Flags().StringSlice("method", nil, "HTTP method the rule allows, repeat for more (default every method)")
		_ = c.MarkFlagRequired("host")
		proxyRulesCmd.AddCommand(c)
	}
	proxyCmd.AddCommand(proxyRulesCmd)
}
