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

package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	agentproxy "github.com/DopplerTest/agent-proxy"
	"gopkg.in/yaml.v3"
)

// editYAMLFile changes the YAML file at path as a tree of nodes, so its comments and
// every key edit does not touch stay as they are. check reads the result the way the
// proxy will, and a result it refuses is not saved. The caller holds the write lock.
func editYAMLFile(path string, edit func(root *yaml.Node) error, check func([]byte) error) error {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var doc yaml.Node
	if len(bytes.TrimSpace(data)) > 0 {
		if err := yaml.Unmarshal(data, &doc); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	if doc.Kind == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return fmt.Errorf("%s is not a YAML mapping", path)
	}
	if err := edit(root); err != nil {
		return err
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	if err := check(out.Bytes()); err != nil {
		return err
	}
	return WriteFileAtomic(path, out.Bytes())
}

// editConfigPolicy edits the policy file of configID under the write lock, once it has
// checked that the config is still added, so an edit that races configs remove does
// not make the removed config's file again.
func editConfigPolicy(configID string, edit func(root *yaml.Node) error) error {
	path := ConfigPolicyPath(configID)
	return WithWriteLock(func() error {
		state, err := LoadState()
		if err != nil {
			return err
		}
		if _, ok := state.FindConfig(configID); !ok {
			return fmt.Errorf("%s: %w", configID, ErrConfigNotAdded)
		}
		return editYAMLFile(path, edit, checkPolicy(path))
	})
}

// mapValue returns the value of key in the mapping m, or nil.
func mapValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setMapValue sets key in the mapping m to value. A key that was there keeps its place
// and its comments. A value that replaces a null keeps the null's comments.
func setMapValue(m *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			old := m.Content[i+1]
			value.HeadComment, value.LineComment, value.FootComment = old.HeadComment, old.LineComment, old.FootComment
			m.Content[i+1] = value
			return
		}
	}
	m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

// deleteMapValue removes key from the mapping m.
func deleteMapValue(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

func scalar(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func sequence(values []string) *yaml.Node {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, v := range values {
		seq.Content = append(seq.Content, scalar(v))
	}
	if len(values) > 0 && len(strings.Join(values, ", ")) < 60 {
		seq.Style = yaml.FlowStyle
	}
	return seq
}

// splitList reads a comma-separated value. An empty value is an empty list.
func splitList(value string) []string {
	var out []string
	for _, v := range strings.Split(value, ",") {
		if v = strings.TrimSpace(v); v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func checkState(data []byte) error {
	_, err := parseState(data)
	return err
}

func checkPolicy(path string) func([]byte) error {
	return func(data []byte) error {
		cfg, err := parseProxyConfig(data)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if _, err := cfg.BindingResolver(); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	}
}

// StateSettings are the settings of proxy.yaml that settings set changes.
var StateSettings = []string{"listen_address", "default_unbound", "passthrough"}

// SetStateSetting changes one setting of proxy.yaml and keeps everything else in it.
// passthrough takes a comma-separated list, which replaces the list.
func SetStateSetting(key, value string) error {
	var node *yaml.Node
	switch key {
	case "listen_address":
		_, port, err := net.SplitHostPort(value)
		if err != nil {
			return fmt.Errorf("listen_address must be host:port: %w", err)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("listen_address needs a port from 1 to 65535, got %q", port)
		}
		node = scalar(value)
	case "default_unbound":
		if value != "deny" && value != "trust-first-use" {
			return fmt.Errorf("default_unbound must be deny or trust-first-use, got %q", value)
		}
		node = scalar(value)
	case "passthrough":
		hosts := splitList(value)
		for _, host := range hosts {
			if strings.ContainsAny(host, "/ ") {
				return fmt.Errorf("a passthrough host is a host name such as claude.ai, got %q", host)
			}
		}
		node = sequence(hosts)
	default:
		return fmt.Errorf("%q is not a setting. Settings: %s", key, strings.Join(StateSettings, ", "))
	}
	return WithWriteLock(func() error {
		if _, err := os.Stat(StatePath()); errors.Is(err, os.ErrNotExist) {
			if err := SaveState(NewState()); err != nil {
				return err
			}
		}
		return editYAMLFile(StatePath(), func(root *yaml.Node) error {
			setMapValue(root, key, node)
			return nil
		}, checkState)
	})
}

// ruleNode is rule as a policy file writes it, with no empty list.
func ruleNode(rule agentproxy.Rule) *yaml.Node {
	m := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setMapValue(m, "host", scalar(rule.Host))
	if len(rule.Paths) > 0 {
		setMapValue(m, "paths", sequence(rule.Paths))
	}
	if len(rule.Methods) > 0 {
		setMapValue(m, "methods", sequence(rule.Methods))
	}
	if rule.Once {
		setMapValue(m, "once", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
		setMapValue(m, "expires", scalar(rule.Expires.UTC().Format(time.RFC3339)))
		setMapValue(m, "grant", scalar(rule.Grant))
		setMapValue(m, "run", scalar(rule.Run))
		setMapValue(m, "link", scalar(rule.Link))
	}
	return m
}

func sameRule(a, b agentproxy.Rule) bool {
	upper := func(ms []string) []string {
		out := make([]string, len(ms))
		for i, m := range ms {
			out[i] = strings.ToUpper(m)
		}
		slices.Sort(out)
		return out
	}
	paths := func(ps []string) []string {
		out := slices.Clone(ps)
		slices.Sort(out)
		return out
	}
	return a.Host == b.Host && slices.Equal(paths(a.Paths), paths(b.Paths)) && slices.Equal(upper(a.Methods), upper(b.Methods)) &&
		a.Once == b.Once && a.Grant == b.Grant
}

func checkRule(secret string, rule agentproxy.Rule) error {
	if !ValidSecretName(secret) {
		return fmt.Errorf("%q is not a secret name", secret)
	}
	if rule.Host == "" || strings.ContainsAny(rule.Host, "/: ") {
		return fmt.Errorf("host must be a host name such as api.example.com or *.example.com, got %q", rule.Host)
	}
	return nil
}

// bindingsOf returns the bindings mapping of a policy file, making it when it is null.
func bindingsOf(root *yaml.Node) *yaml.Node {
	b := mapValue(root, "bindings")
	if b == nil || b.Kind != yaml.MappingNode {
		b = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setMapValue(root, "bindings", b)
	}
	return b
}

// AddBindingRule adds rule to secret's bindings in the policy file of configID. A rule
// that is already there is not added twice.
func AddBindingRule(configID, secret string, rule agentproxy.Rule) error {
	if err := checkRule(secret, rule); err != nil {
		return err
	}
	return editConfigPolicy(configID, func(root *yaml.Node) error {
		bindings := bindingsOf(root)
		rules := mapValue(bindings, secret)
		if rules == nil || rules.Kind != yaml.SequenceNode {
			rules = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			setMapValue(bindings, secret, rules)
		}
		for _, item := range rules.Content {
			var existing agentproxy.Rule
			if item.Decode(&existing) == nil && sameRule(existing, rule) {
				return nil
			}
		}
		rules.Content = append(rules.Content, ruleNode(rule))
		return nil
	})
}

// ErrNoSuchRule is RemoveBindingRule's error when no rule matches.
var ErrNoSuchRule = errors.New("no such rule")

// RemoveBindingRule removes each of secret's rules in the policy file of configID that
// has rule's host, paths and methods. A secret left with no rule is removed.
func RemoveBindingRule(configID, secret string, rule agentproxy.Rule) error {
	if err := checkRule(secret, rule); err != nil {
		return err
	}
	return editConfigPolicy(configID, func(root *yaml.Node) error {
		bindings := mapValue(root, "bindings")
		var rules *yaml.Node
		if bindings != nil && bindings.Kind == yaml.MappingNode {
			rules = mapValue(bindings, secret)
		}
		if rules == nil || rules.Kind != yaml.SequenceNode {
			return ErrNoSuchRule
		}
		before := len(rules.Content)
		rules.Content = slices.DeleteFunc(rules.Content, func(item *yaml.Node) bool {
			var existing agentproxy.Rule
			return item.Decode(&existing) == nil && sameRule(existing, rule)
		})
		if len(rules.Content) == before {
			return ErrNoSuchRule
		}
		if len(rules.Content) == 0 {
			deleteMapValue(bindings, secret)
		}
		return nil
	})
}

// AddGrant adds an Allow Once grant for secret: a once-rule that the running proxy of
// rule.Run honors for the requests of one task, starting at its first use, or not at
// all after rule.Expires.
func AddGrant(configID, secret string, rule agentproxy.Rule) error {
	if !rule.Once || rule.Grant == "" || rule.Run == "" || rule.Link == "" || rule.Expires.IsZero() {
		return errors.New("a grant needs once, expires, grant, run and link")
	}
	if err := checkRule(secret, rule); err != nil {
		return err
	}
	return editConfigPolicy(configID, func(root *yaml.Node) error {
		bindings := bindingsOf(root)
		// A grant ID names one grant, so a second one with the same ID, perhaps for
		// another run, is refused rather than taken for the first.
		for i := 0; i+1 < len(bindings.Content); i += 2 {
			for _, item := range bindings.Content[i+1].Content {
				var r agentproxy.Rule
				if item.Decode(&r) == nil && r.Once && r.Grant == rule.Grant {
					return fmt.Errorf("grant %s is already in the policy", rule.Grant)
				}
			}
		}
		rules := mapValue(bindings, secret)
		if rules == nil || rules.Kind != yaml.SequenceNode {
			rules = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
			setMapValue(bindings, secret, rules)
		}
		rules.Content = append(rules.Content, ruleNode(rule))
		return nil
	})
}

// RemoveGrant removes the once-rule with this grant ID from the policy file of
// configID, whichever secret it is under.
func RemoveGrant(configID, grant string) error {
	return editConfigPolicy(configID, func(root *yaml.Node) error {
		bindings := mapValue(root, "bindings")
		if bindings == nil || bindings.Kind != yaml.MappingNode {
			return ErrNoSuchRule
		}
		found := false
		for i := 0; i+1 < len(bindings.Content); i += 2 {
			rules := bindings.Content[i+1]
			if rules.Kind != yaml.SequenceNode {
				continue
			}
			rules.Content = slices.DeleteFunc(rules.Content, func(item *yaml.Node) bool {
				var r agentproxy.Rule
				match := item.Decode(&r) == nil && r.Once && r.Grant == grant
				found = found || match
				return match
			})
		}
		if !found {
			return ErrNoSuchRule
		}
		for i := 0; i+1 < len(bindings.Content); {
			if rules := bindings.Content[i+1]; rules.Kind == yaml.SequenceNode && len(rules.Content) == 0 {
				bindings.Content = append(bindings.Content[:i], bindings.Content[i+2:]...)
				continue
			}
			i += 2
		}
		return nil
	})
}

// SetPolicyValue changes one value of the policy file of configID and keeps everything
// else in it. key is unbound (deny or trust-first-use), pass_by_value (a
// comma-separated list that replaces the list), or method.<SECRET> (a JSON object
// with the keys of a method, or an empty value to remove the method).
func SetPolicyValue(configID, key, value string) error {
	var edit func(root *yaml.Node) error
	switch {
	case key == "unbound":
		if value != "deny" && value != "trust-first-use" {
			return fmt.Errorf("unbound must be deny or trust-first-use, got %q", value)
		}
		edit = func(root *yaml.Node) error { setMapValue(root, "unbound", scalar(value)); return nil }
	case key == "pass_by_value":
		names := splitList(value)
		for _, name := range names {
			if !ValidSecretName(name) {
				return fmt.Errorf("%q is not a secret name", name)
			}
		}
		edit = func(root *yaml.Node) error { setMapValue(root, "pass_by_value", sequence(names)); return nil }
	case strings.HasPrefix(key, "method."):
		secret := strings.TrimPrefix(key, "method.")
		if !ValidSecretName(secret) {
			return fmt.Errorf("%q is not a secret name", secret)
		}
		var method *yaml.Node
		if value != "" {
			var m CredentialMethod
			dec := json.NewDecoder(strings.NewReader(value))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&m); err != nil {
				return fmt.Errorf("the method must be a JSON object with kind, token_url, client_id, scopes, service, region or access_key_id: %w", err)
			}
			method = &yaml.Node{}
			if err := method.Encode(m); err != nil {
				return err
			}
		}
		edit = func(root *yaml.Node) error {
			methods := mapValue(root, "methods")
			if method == nil {
				if methods != nil && methods.Kind == yaml.MappingNode {
					deleteMapValue(methods, secret)
				}
				return nil
			}
			if methods == nil || methods.Kind != yaml.MappingNode {
				methods = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				setMapValue(root, "methods", methods)
			}
			setMapValue(methods, secret, method)
			return nil
		}
	default:
		return fmt.Errorf("%q is not a policy key. Keys: unbound, pass_by_value, method.<SECRET>", key)
	}
	return editConfigPolicy(configID, edit)
}
