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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// useTempHome points the proxy root at a temporary home folder, so no test reads or
// writes the real ~/.doppler.
func useTempHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	return home
}

func testConfig(id, project, config string) ConfigEntry {
	return ConfigEntry{ID: id, Project: project, Config: config}
}

func TestRootIsUnderHome(t *testing.T) {
	home := useTempHome(t)
	if got, want := Root(), filepath.Join(home, ".doppler", "proxy"); got != want {
		t.Fatalf("Root() = %q, want %q", got, want)
	}
}

func TestLoadStateWithNoFileIsEmpty(t *testing.T) {
	useTempHome(t)
	s, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if s.Version != StateVersion || s.ListenAddress != DefaultListenAddress || len(s.Configs) != 0 || len(s.Links) != 0 {
		t.Fatalf("unexpected empty state: %+v", s)
	}
}

func TestSaveStateRoundTripsAndIsPrivate(t *testing.T) {
	useTempHome(t)
	if err := os.MkdirAll(Root(), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(StatePath(), []byte("version: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := NewState()
	s.Configs = append(s.Configs, testConfig("cfg-1", "web", "dev"))
	link, err := s.NewLink("cfg-1", "", "2026-11-30T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	s.Links = append(s.Links, link)
	s.GlobalLink = link.ID
	if err := SaveState(s); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{StatePath(): 0o600, Root(): 0o700} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %o, want %o", path, got, want)
		}
	}
	got, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if got.GlobalLink != link.ID || got.Links[0].Token != link.Token || got.Configs[0].Label() != "web/dev" {
		t.Fatalf("state did not round-trip: %+v", got)
	}
}

func TestLoadStateRefusesWhatItCannotRead(t *testing.T) {
	cases := map[string]struct {
		yaml string
		want string
	}{
		"unknown key":    {"version: 1\nlisten_adress: 0.0.0.0:1\n", "listen_adress"},
		"newer version":  {"version: 2\n", "version 2"},
		"bad unbound":    {"version: 1\ndefault_unbound: allow\n", "default_unbound"},
		"dangling link":  {"version: 1\nlinks:\n  - id: lnk_0011aabb\n    config: nope\n    token: " + strings.Repeat("a", 64) + "\n", "not in configs"},
		"short token":    {"version: 1\nconfigs:\n  - id: c\nlinks:\n  - id: lnk_0011aabb\n    config: c\n    token: abc\n", "64 hex"},
		"bad link id":    {"version: 1\nconfigs:\n  - id: c\nlinks:\n  - id: link1\n    config: c\n    token: " + strings.Repeat("a", 64) + "\n", "link ID"},
		"global missing": {"version: 1\nglobal_link: lnk_0011aabb\n", "global_link"},
		"path in id":     {"version: 1\nconfigs:\n  - id: ../x\n", "not valid"},
		"relative dir":   {"version: 1\nconfigs:\n  - id: c\nlinks:\n  - id: lnk_0011aabb\n    dir: work/site\n    config: c\n    token: " + strings.Repeat("a", 64) + "\n", "not an absolute path"},
		"dir twice": {"version: 1\nconfigs:\n  - id: c\nlinks:\n  - id: lnk_0011aabb\n    dir: /work/site\n    config: c\n    token: " + strings.Repeat("a", 64) +
			"\n  - id: lnk_0011aabc\n    dir: /work/site/\n    config: c\n    token: " + strings.Repeat("b", 64) + "\n", "same directory"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			useTempHome(t)
			if err := WriteFileAtomic(StatePath(), []byte(tc.yaml)); err != nil {
				t.Fatal(err)
			}
			_, err := LoadState()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("LoadState() error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

func TestFindConfigByIDOrLabel(t *testing.T) {
	s := NewState()
	s.Configs = []ConfigEntry{testConfig("id-a", "web", "dev"), testConfig("id-b", "web", "prd")}
	for _, ref := range []string{"id-b", "web/prd"} {
		c, ok := s.FindConfig(ref)
		if !ok || c.ID != "id-b" {
			t.Errorf("FindConfig(%q) = %v, %v", ref, c, ok)
		}
	}
	if _, ok := s.FindConfig("web/stg"); ok {
		t.Error("FindConfig found a config that is not there")
	}
}

func TestLinkForPicksTheDeepestWholeDirectory(t *testing.T) {
	s := NewState()
	s.Links = []LinkEntry{
		{ID: "lnk_00000001", Dir: ""},
		{ID: "lnk_00000002", Dir: "/a/b"},
		{ID: "lnk_00000003", Dir: "/a/b/c"},
	}
	cases := map[string]string{
		"/a/b":       "lnk_00000002",
		"/a/b/x":     "lnk_00000002",
		"/a/b/c/d":   "lnk_00000003",
		"/a/bc":      "",
		"/elsewhere": "",
	}
	// The answer does not depend on the order proxy.yaml lists the links in.
	for _, order := range [][]LinkEntry{s.Links, {s.Links[2], s.Links[1], s.Links[0]}} {
		s.Links = order
		for dir, want := range cases {
			l, ok := s.LinkFor(dir)
			got := ""
			if ok {
				got = l.ID
			}
			if got != want {
				t.Errorf("LinkFor(%q) = %q, want %q", dir, got, want)
			}
		}
	}
}

// Linking a directory that has a link replaces that link with a new ID and token.
func TestLinkDirectoryReplacesTheDirectorysLink(t *testing.T) {
	s := NewState()
	s.Configs = []ConfigEntry{testConfig("c", "p", "c"), testConfig("d", "p", "d")}
	global, _ := s.NewLink("c", "", "now")
	s.Links = []LinkEntry{global}
	s.GlobalLink = global.ID
	first, replaced, err := s.LinkDirectory("c", "/work/site", "now")
	if err != nil || replaced != nil {
		t.Fatalf("LinkDirectory() = %+v, %v, %v", first, replaced, err)
	}
	second, replaced, err := s.LinkDirectory("d", "/work/site", "later")
	if err != nil || replaced == nil || replaced.ID != first.ID {
		t.Fatalf("LinkDirectory() replaced %+v, %v", replaced, err)
	}
	if second.ID == first.ID || second.Token == first.Token || second.Config != "d" || second.Dir != "/work/site" {
		t.Fatalf("second link = %+v, first = %+v", second, first)
	}
	if _, ok := s.FindLink(first.ID); ok {
		t.Fatal("the replaced link is still in the state")
	}
	if l, ok := s.LinkAt("/work/site/"); !ok || l.ID != second.ID {
		t.Fatalf("LinkAt() = %+v, %v", l, ok)
	}
	if _, ok := s.LinkAt("/work"); ok {
		t.Fatal("LinkAt matched a directory that holds the link's directory")
	}
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNewLinkHasAnIDAndTokenTheStateAccepts(t *testing.T) {
	s := NewState()
	s.Configs = []ConfigEntry{testConfig("c", "p", "c")}
	l, err := s.NewLink("c", "", "now")
	if err != nil {
		t.Fatal(err)
	}
	s.Links = append(s.Links, l)
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
}

func TestMaskKeyIsMintedOnceAndKept(t *testing.T) {
	useTempHome(t)
	first, err := LoadOrMintMaskKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 32 {
		t.Fatalf("mask key is %d bytes", len(first))
	}
	second, err := LoadOrMintMaskKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("the mask key changed between loads")
	}
	info, err := os.Stat(MaskKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mask-key mode = %o", info.Mode().Perm())
	}
}

func TestBadMaskKeyIsAnErrorAndIsNotReplaced(t *testing.T) {
	useTempHome(t)
	if err := WriteFileAtomic(MaskKeyPath(), []byte("not-hex\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrMintMaskKey(); err == nil {
		t.Fatal("a bad mask key was accepted")
	}
	data, _ := os.ReadFile(MaskKeyPath())
	if string(data) != "not-hex\n" {
		t.Fatalf("the bad mask key was replaced with %q", data)
	}
}

func TestWritersUnderTheWriteLockAllTakeEffect(t *testing.T) {
	useTempHome(t)
	const writers = 8
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- WithWriteLock(func() error {
				s, err := LoadState()
				if err != nil {
					return err
				}
				s.Configs = append(s.Configs, testConfig(fmt.Sprintf("cfg-%d", i), "p", fmt.Sprint(i)))
				return SaveState(s)
			})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	s, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Configs) != writers {
		t.Fatalf("%d of %d writes took effect", len(s.Configs), writers)
	}
}

func TestRunLockAllowsOneProxy(t *testing.T) {
	useTempHome(t)
	if _, running, err := ReadLock(); err != nil || running {
		t.Fatalf("ReadLock() before any proxy = %v, %v", running, err)
	}
	first, err := AcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Write(LockInfo{PID: 4242, ListenAddress: "127.0.0.1:14322"}); err != nil {
		t.Fatal(err)
	}
	_, err = AcquireLock()
	var held *AlreadyRunningError
	if !errors.As(err, &held) || held.Info.PID != 4242 || !strings.Contains(err.Error(), "127.0.0.1:14322") {
		t.Fatalf("second AcquireLock() = %v, want the first proxy's address and PID", err)
	}
	info, running, err := ReadLock()
	if err != nil || !running || info.PID != 4242 {
		t.Fatalf("ReadLock() while held = %+v, %v, %v", info, running, err)
	}
	first.Release()
	if _, running, err := ReadLock(); err != nil || running {
		t.Fatalf("ReadLock() after release = %v, %v", running, err)
	}
	again, err := AcquireLock()
	if err != nil {
		t.Fatalf("AcquireLock() after release = %v", err)
	}
	again.Release()
}

func TestValidSecretName(t *testing.T) {
	for name, want := range map[string]bool{
		"GITHUB_TOKEN": true, "_X": true, "a1": true,
		"1A": false, "A-B": false, "A B": false, "": false, "A\nB": false, "A:": false,
	} {
		if got := ValidSecretName(name); got != want {
			t.Errorf("ValidSecretName(%q) = %v", name, got)
		}
	}
}

func TestAcquireLockEmptiesWhatAnEarlierRunLeft(t *testing.T) {
	useTempHome(t)
	if err := WriteFileAtomic(RunLockPath(), []byte(`{"pid": 4242, "listen_address": "127.0.0.1:1"}`)); err != nil {
		t.Fatal(err)
	}
	lock, err := AcquireLock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	if data, _ := os.ReadFile(RunLockPath()); len(data) != 0 {
		t.Fatalf("the lock file still holds %q", data)
	}
}

// ReadLock holds the run lock for a moment to see whether a proxy holds it. A start
// at that moment waits instead of reporting another proxy.
func TestAcquireLockIsNotRefusedByAReader(t *testing.T) {
	useTempHome(t)
	probe, err := openLockFile(RunLockPath())
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if err := lockFile(probe, false); err != nil {
		t.Fatal(err)
	}
	// The reader is done with the file before the deferred Close above runs.
	unlocked := make(chan struct{})
	go func() {
		defer close(unlocked)
		time.Sleep(100 * time.Millisecond)
		unlockFile(probe)
	}()
	defer func() { <-unlocked }()
	lock, err := AcquireLock()
	if err != nil {
		t.Fatalf("AcquireLock() while a reader held the lock for a moment: %v", err)
	}
	lock.Release()
}

func TestResolveConfigRefusesALabelTwoWorkplacesShare(t *testing.T) {
	s := NewState()
	s.Configs = []ConfigEntry{
		{ID: "id-x", Project: "backend", Config: "dev", WorkplaceName: "X"},
		{ID: "id-y", Project: "backend", Config: "dev", WorkplaceName: "Y"},
	}
	if _, err := s.ResolveConfig("backend/dev"); err == nil || !strings.Contains(err.Error(), "id-x (X), id-y (Y)") {
		t.Fatalf("ResolveConfig() error = %v, want both IDs named", err)
	}
	if c, err := s.ResolveConfig("id-y"); err != nil || c.WorkplaceName != "Y" {
		t.Fatalf("ResolveConfig(id-y) = %v, %v", c, err)
	}
	if _, err := s.ResolveConfig("backend/prd"); !errors.Is(err, ErrConfigNotAdded) {
		t.Fatalf("ResolveConfig() of a config not added = %v", err)
	}
}
