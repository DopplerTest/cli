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
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"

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
