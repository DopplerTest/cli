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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// StateVersion is the version of proxy.yaml this CLI reads and writes.
const StateVersion = 1

// DefaultListenAddress is where the proxy listens when proxy.yaml names no address.
const DefaultListenAddress = "127.0.0.1:14322"

// ProxyState is proxy.yaml: the settings every config shares, the configs the proxy
// can serve, and the links that choose between them.
type ProxyState struct {
	Version          int           `yaml:"version"`
	ListenAddress    string        `yaml:"listen_address"`
	Passthrough      []string      `yaml:"passthrough"`
	ProtocolUpgrades string        `yaml:"protocol_upgrades,omitempty"`
	DefaultUnbound   string        `yaml:"default_unbound,omitempty"`
	GlobalLink       string        `yaml:"global_link,omitempty"`
	Configs          []ConfigEntry `yaml:"configs"`
	Links            []LinkEntry   `yaml:"links"`
	// Cleanup are the service tokens that could not be revoked yet.
	Cleanup []CleanupEntry `yaml:"cleanup,omitempty"`
}

// ConfigEntry is one Doppler config added to the proxy. ID is the config's ID in
// Doppler, so a rename there keeps its state. Project and Config are the names it had
// when it was added, for display only.
type ConfigEntry struct {
	ID             string `yaml:"id" json:"id"`
	Project        string `yaml:"project" json:"project"`
	Config         string `yaml:"config" json:"config"`
	WorkplaceSlug  string `yaml:"workplace_slug" json:"workplace_slug"`
	WorkplaceName  string `yaml:"workplace_name" json:"workplace_name"`
	TokenSlug      string `yaml:"token_slug" json:"token_slug"`
	TokenName      string `yaml:"token_name" json:"token_name"`
	TokenExpiresAt string `yaml:"token_expires_at" json:"token_expires_at"`
	AddedAt        string `yaml:"added_at" json:"added_at"`
}

// Label is how the config is named to a person.
func (c ConfigEntry) Label() string {
	return c.Project + "/" + c.Config
}

// CleanupEntry is a service token the proxy no longer uses that is still live in
// Doppler. It stays until a revoke succeeds. TokenFile, when set, holds the token
// itself, which a revoke from outside the token's workplace needs.
type CleanupEntry struct {
	ConfigID      string `yaml:"config_id" json:"config_id"`
	WorkplaceSlug string `yaml:"workplace_slug" json:"workplace_slug"`
	Project       string `yaml:"project" json:"project"`
	Config        string `yaml:"config" json:"config"`
	TokenSlug     string `yaml:"token_slug" json:"token_slug"`
	TokenFile     string `yaml:"token_file,omitempty" json:"-"`
}

// ValidSlug reports whether slug, a config ID or a service token's slug, can name a
// file or folder of the proxy. A slug from Doppler is checked before it becomes a path.
func ValidSlug(slug string) bool {
	return slug != "" && !strings.ContainsAny(slug, `/\`) && slug != "." && slug != ".."
}

// CleanupTokenPath is where the token of a cleanup record is kept until it is revoked.
func CleanupTokenPath(tokenSlug string) string {
	return filepath.Join(Root(), "cleanup", tokenSlug)
}

// LinkEntry is a client identity. Its placeholders are derived from ID, so ID never
// changes, and Token is what a client presents to the proxy.
type LinkEntry struct {
	ID        string `yaml:"id"`
	Dir       string `yaml:"dir"`
	Config    string `yaml:"config"`
	Token     string `yaml:"token"`
	CreatedAt string `yaml:"created_at"`
}

// NewState is the state of a machine where no config has been added.
func NewState() *ProxyState {
	return &ProxyState{
		Version:       StateVersion,
		ListenAddress: DefaultListenAddress,
		Passthrough:   append([]string(nil), defaultPassthrough...),
		Configs:       []ConfigEntry{},
		Links:         []LinkEntry{},
	}
}

// Root is the folder every proxy file lives in. It is under the user's home folder for
// every build, and the CLI's --config-dir does not move it, so the app and the CLI
// always find the same proxy.
func Root() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		home = "."
	}
	return filepath.Join(home, ".doppler", "proxy")
}

func StatePath() string          { return filepath.Join(Root(), "proxy.yaml") }
func MaskKeyPath() string        { return filepath.Join(Root(), "mask-key") }
func RunLockPath() string        { return filepath.Join(Root(), "proxy.lock") }
func WriteLockPath() string      { return filepath.Join(Root(), "proxy.yaml.lock") }
func LogPath() string            { return filepath.Join(Root(), "proxy.log") }
func EventsPath() string         { return filepath.Join(Root(), "events.jsonl") }
func ConfigDir(id string) string { return filepath.Join(Root(), "configs", id) }
func ConfigTokenPath(id string) string {
	return filepath.Join(ConfigDir(id), "token")
}
func ConfigPolicyPath(id string) string {
	return filepath.Join(ConfigDir(id), "config.yaml")
}
func LinkDir(id string) string     { return filepath.Join(Root(), "links", id) }
func LinkEnvPath(id string) string { return filepath.Join(LinkDir(id), "agent.env") }

// ContainerBundlePath is the CA bundle proxy env --ca-path writes for a container to
// mount. Its name stays the same as its contents change, so a mount keeps working.
func ContainerBundlePath(id string) string { return filepath.Join(LinkDir(id), "ca-bundle.crt") }

// LoadState reads proxy.yaml. A missing file is a machine with no config yet, not an
// error. An unknown key fails the load, so a typo is reported and not ignored.
func LoadState() (*ProxyState, error) {
	data, err := os.ReadFile(StatePath())
	if errors.Is(err, os.ErrNotExist) {
		return NewState(), nil
	}
	if err != nil {
		return nil, err
	}
	return parseState(data)
}

func parseState(data []byte) (*ProxyState, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return NewState(), nil
	}
	var s ProxyState
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%s: %w", StatePath(), err)
	}
	if s.Version > StateVersion {
		return nil, fmt.Errorf("%s has version %d, and this CLI reads version %d. Update the CLI", StatePath(), s.Version, StateVersion)
	}
	if s.Version == 0 {
		s.Version = StateVersion
	}
	if s.ListenAddress == "" {
		s.ListenAddress = DefaultListenAddress
	}
	if s.Configs == nil {
		s.Configs = []ConfigEntry{}
	}
	if s.Links == nil {
		s.Links = []LinkEntry{}
	}
	if err := s.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", StatePath(), err)
	}
	return &s, nil
}

func (s *ProxyState) validate() error {
	switch s.DefaultUnbound {
	case "", "deny", "trust-first-use":
	default:
		return fmt.Errorf("default_unbound must be deny or trust-first-use, got %q", s.DefaultUnbound)
	}
	switch s.ProtocolUpgrades {
	case "", "refuse", "tunnel":
	default:
		return fmt.Errorf("protocol_upgrades must be refuse or tunnel, got %q", s.ProtocolUpgrades)
	}
	configs := map[string]bool{}
	for _, c := range s.Configs {
		if !ValidSlug(c.ID) {
			return fmt.Errorf("config ID %q is not valid", c.ID)
		}
		if configs[c.ID] {
			return fmt.Errorf("config %s is listed twice", c.ID)
		}
		configs[c.ID] = true
	}
	for _, c := range s.Cleanup {
		if !ValidSlug(c.TokenSlug) {
			return fmt.Errorf("cleanup token slug %q is not valid", c.TokenSlug)
		}
	}
	links := map[string]bool{}
	dirs := map[string]string{}
	for _, l := range s.Links {
		if !isLinkID(l.ID) {
			return fmt.Errorf("link ID %q is not lnk_ and 8 hex characters", l.ID)
		}
		if links[l.ID] {
			return fmt.Errorf("link %s is listed twice", l.ID)
		}
		links[l.ID] = true
		if !isLinkToken(l.Token) {
			return fmt.Errorf("link %s has a token that is not 64 hex characters", l.ID)
		}
		if !configs[l.Config] {
			return fmt.Errorf("link %s uses config %q, which is not in configs", l.ID, l.Config)
		}
		if l.Dir == "" {
			continue
		}
		if !filepath.IsAbs(l.Dir) {
			return fmt.Errorf("link %s has the directory %q, which is not an absolute path", l.ID, l.Dir)
		}
		if other, taken := dirs[filepath.Clean(l.Dir)]; taken {
			return fmt.Errorf("links %s and %s have the same directory %s", other, l.ID, l.Dir)
		}
		dirs[filepath.Clean(l.Dir)] = l.ID
	}
	if s.GlobalLink != "" && !links[s.GlobalLink] {
		return fmt.Errorf("global_link %s is not in links", s.GlobalLink)
	}
	return nil
}

// SaveState writes proxy.yaml. Callers hold the write lock (WithWriteLock).
func SaveState(s *ProxyState) error {
	if err := s.validate(); err != nil {
		return err
	}
	data, err := yaml.Marshal(s)
	if err != nil {
		return err
	}
	return WriteFileAtomic(StatePath(), data)
}

// ErrConfigNotAdded is ResolveConfig's error for a ref that names no added config.
var ErrConfigNotAdded = errors.New("config not added")

// ResolveConfig returns the config named by ref, a config ID or <project>/<config>.
// Two configs from different workplaces can share a <project>/<config>, and such a ref
// is an error that names their IDs.
func (s *ProxyState) ResolveConfig(ref string) (*ConfigEntry, error) {
	for i := range s.Configs {
		if s.Configs[i].ID == ref {
			return &s.Configs[i], nil
		}
	}
	var matches []*ConfigEntry
	for i := range s.Configs {
		if s.Configs[i].Label() == ref {
			matches = append(matches, &s.Configs[i])
		}
	}
	switch len(matches) {
	case 0:
		return nil, ErrConfigNotAdded
	case 1:
		return matches[0], nil
	}
	names := make([]string, 0, len(matches))
	for _, c := range matches {
		names = append(names, fmt.Sprintf("%s (%s)", c.ID, c.WorkplaceName))
	}
	return nil, fmt.Errorf("%s names %d added configs: %s. Use the config ID", ref, len(matches), strings.Join(names, ", "))
}

// FindConfig returns the config ResolveConfig finds for ref, if it finds exactly one.
func (s *ProxyState) FindConfig(ref string) (*ConfigEntry, bool) {
	c, err := s.ResolveConfig(ref)
	return c, err == nil
}

// FindLink returns the link with this ID.
func (s *ProxyState) FindLink(id string) (*LinkEntry, bool) {
	for i := range s.Links {
		if s.Links[i].ID == id {
			return &s.Links[i], true
		}
	}
	return nil, false
}

// LinkFor returns the link whose directory is the deepest one that holds dir. A link
// with no directory never matches.
func (s *ProxyState) LinkFor(dir string) (*LinkEntry, bool) {
	var best *LinkEntry
	for i := range s.Links {
		l := &s.Links[i]
		if l.Dir == "" || !DirHolds(l.Dir, dir) {
			continue
		}
		if best == nil || len(l.Dir) > len(best.Dir) {
			best = l
		}
	}
	return best, best != nil
}

// LinkAt returns the link whose directory is dir itself.
func (s *ProxyState) LinkAt(dir string) (*LinkEntry, bool) {
	for i := range s.Links {
		if s.Links[i].Dir != "" && filepath.Clean(s.Links[i].Dir) == filepath.Clean(dir) {
			return &s.Links[i], true
		}
	}
	return nil, false
}

// LinkDirectory gives dir a new link to configID, with an ID and token no link has had
// in s. A directory has at most one link, so the link dir had before is removed and
// returned.
func (s *ProxyState) LinkDirectory(configID, dir, now string) (LinkEntry, *LinkEntry, error) {
	link, err := s.NewLink(configID, dir, now)
	if err != nil {
		return LinkEntry{}, nil, err
	}
	var replaced *LinkEntry
	if old, ok := s.LinkAt(dir); ok {
		copied := *old
		replaced = &copied
		s.RemoveLink(old.ID)
	}
	s.Links = append(s.Links, link)
	return link, replaced, nil
}

// RemoveLink removes the link with this ID.
func (s *ProxyState) RemoveLink(id string) {
	s.Links = slices.DeleteFunc(s.Links, func(l LinkEntry) bool { return l.ID == id })
}

// DirHolds reports whether dir is base or inside it, comparing whole path segments,
// so /a/b holds /a/b/c and not /a/bc.
func DirHolds(base, dir string) bool {
	base = filepath.Clean(base)
	dir = filepath.Clean(dir)
	if base == dir {
		return true
	}
	if !strings.HasSuffix(base, string(filepath.Separator)) {
		base += string(filepath.Separator)
	}
	return strings.HasPrefix(dir, base)
}

// LinksFor returns the links that use the config with this ID.
func (s *ProxyState) LinksFor(configID string) []LinkEntry {
	var out []LinkEntry
	for _, l := range s.Links {
		if l.Config == configID {
			out = append(out, l)
		}
	}
	return out
}

// NewLink makes a link with a fresh ID and token that no other link in s has.
func (s *ProxyState) NewLink(configID, dir, now string) (LinkEntry, error) {
	for {
		id, err := randomHex(4)
		if err != nil {
			return LinkEntry{}, err
		}
		if _, taken := s.FindLink("lnk_" + id); taken {
			continue
		}
		token, err := randomHex(32)
		if err != nil {
			return LinkEntry{}, err
		}
		return LinkEntry{ID: "lnk_" + id, Dir: dir, Config: configID, Token: token, CreatedAt: now}, nil
	}
}

func isLinkID(s string) bool {
	return strings.HasPrefix(s, "lnk_") && isLowerHex(strings.TrimPrefix(s, "lnk_"), 8)
}

func isLinkToken(s string) bool { return isLowerHex(s, 64) }

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// LoadOrMintMaskKey returns the key every placeholder is derived from, creating it on
// first use. A key file that is not 64 hex characters is an error and is never
// replaced, because a new key would change every placeholder an agent holds.
func LoadOrMintMaskKey() ([]byte, error) {
	data, err := os.ReadFile(MaskKeyPath())
	if err == nil {
		text := strings.TrimSpace(string(data))
		if !isLowerHex(strings.ToLower(text), 64) {
			return nil, fmt.Errorf("%s is not 64 hex characters. Restore it from a backup, or delete it to make a new key, which changes every placeholder", MaskKeyPath())
		}
		return hex.DecodeString(text)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	text, err := randomHex(32)
	if err != nil {
		return nil, err
	}
	if err := WriteFileAtomic(MaskKeyPath(), []byte(text+"\n")); err != nil {
		return nil, err
	}
	return hex.DecodeString(text)
}

var secretNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidSecretName reports whether name can be written to a YAML key and an env file
// as it is.
func ValidSecretName(name string) bool {
	return secretNamePattern.MatchString(name)
}

// WriteFileAtomic writes data to a temporary file beside path and renames it over
// path, so a reader never sees half a file. The file ends up 0600 and its folder 0700,
// even when either existed with a looser mode.
func WriteFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
