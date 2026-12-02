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
	"bufio"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DopplerHQ/cli/pkg/proxy"
	"github.com/DopplerHQ/cli/pkg/version"
	"github.com/spf13/pflag"
)

// A plain proxy start accepts connections from this machine only. A wider bind has to
// be asked for with --address or listen_address. The flag has no default of its own,
// so its help names one default, listen_address.
func TestProxyStartListensOnLoopbackByDefault(t *testing.T) {
	if got := proxyStartCmd.Flags().Lookup("address").DefValue; got != "" {
		t.Fatalf("--address default = %q, want none, so listen_address is the default", got)
	}
	if proxy.DefaultListenAddress != "127.0.0.1:14322" {
		t.Fatalf("proxy.yaml's default listen address = %q", proxy.DefaultListenAddress)
	}
}

// proxy start has these flags, with this help, and no other. The proxy library is the
// only proxy there is, so there is no engine to choose.
func TestProxyStartFlagHelp(t *testing.T) {
	want := map[string]string{
		"address":              "address the proxy listens on (default listen_address in proxy.yaml)",
		"log-file":             "write proxy logs to this file (default ~/.doppler/proxy/proxy.log)",
		"passthrough":          "extra hostnames to blind-tunnel, added to the passthrough list in proxy.yaml",
		"upstream-proxy":       "chain the proxy's own outbound connections through another HTTP proxy, such as http://127.0.0.1:3128",
		"allow-private-egress": "let the proxy connect to loopback and private-network addresses (local development against a local upstream only)",
	}
	got := map[string]string{}
	proxyStartCmd.LocalNonPersistentFlags().VisitAll(func(f *pflag.Flag) {
		if f.Name != "help" {
			got[f.Name] = f.Usage
		}
	})
	if !maps.Equal(got, want) {
		t.Errorf("proxy start's flags = %q, want %q", got, want)
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// startProxy runs proxy start in the background with home as the home folder, and
// waits until it holds the run lock and accepts connections.
func startProxy(t *testing.T, home, address string, extra ...string) *exec.Cmd {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{"--config-dir", filepath.Join(home, ".doppler"), "--no-check-version", "proxy", "start", "--address", address}, extra...)
	child := exec.Command(self, args...)
	child.Dir = home
	child.Env = append(slices.DeleteFunc(os.Environ(), func(entry string) bool {
		return strings.HasPrefix(entry, "DOPPLER_")
	}), runCLIEnv+"=1", "HOME="+home)
	logPath := filepath.Join(t.TempDir(), "start.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatal(err)
	}
	child.Stdout, child.Stderr = logFile, logFile
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = child.Process.Signal(syscall.SIGTERM)
		_, _ = child.Process.Wait()
		logFile.Close()
		if t.Failed() {
			out, _ := os.ReadFile(logPath)
			t.Logf("proxy start output:\n%s", out)
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		t.Setenv("HOME", home)
		info, running, _ := proxy.ReadLock()
		if running && info.PID == child.Process.Pid {
			if conn, err := net.Dial("tcp", address); err == nil {
				conn.Close()
				return child
			}
		}
		if time.Now().After(deadline) {
			out, _ := os.ReadFile(logPath)
			t.Fatalf("proxy start did not come up:\n%s", out)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// connectStatus sends a CONNECT through the proxy at address, with token as the
// link token when it is not empty, and returns the status the proxy answered.
func connectStatus(t *testing.T, address, token string) int {
	t.Helper()
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"
	if token != "" {
		req += "Proxy-Authorization: Basic " + basicAuth("doppler", token) + "\r\n"
	}
	if _, err := fmt.Fprint(conn, req+"\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func basicAuth(user, password string) string {
	req, _ := http.NewRequest(http.MethodGet, "http://x", nil)
	req.SetBasicAuth(user, password)
	return strings.TrimPrefix(req.Header.Get("Authorization"), "Basic ")
}

func TestProxyStartAllowsOneProxy(t *testing.T) {
	home := t.TempDir()
	address := freeAddress(t)
	first := startProxy(t, home, address)

	second := runCLI(t, home, "proxy", "start", "--address", freeAddress(t))
	if second.code == 0 || !strings.Contains(second.stderr, address) || !strings.Contains(second.stderr, fmt.Sprint(first.Process.Pid)) {
		t.Fatalf("second start exited %d: %s", second.code, second.stderr)
	}
}

func TestProxyStartWithNoConfigRefusesEveryConnection(t *testing.T) {
	home := t.TempDir()
	address := freeAddress(t)
	startProxy(t, home, address)
	for _, token := range []string{"", strings.Repeat("a", 64)} {
		if got := connectStatus(t, address, token); got != http.StatusProxyAuthRequired {
			t.Errorf("CONNECT with token %q got %d, want 407", token, got)
		}
	}
	state := readState(t, home)
	if len(state.Links) != 0 {
		t.Fatalf("links = %+v", state.Links)
	}
}

func TestProxyStartServesTheGlobalLink(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	address := freeAddress(t)
	startProxy(t, home, address, "--api-host", server.URL)
	state := readState(t, home)
	link := state.Links[0]

	if got := connectStatus(t, address, link.Token); got != http.StatusOK {
		t.Fatalf("CONNECT with the link token got %d", got)
	}
	if got := connectStatus(t, address, strings.Repeat("b", 64)); got != http.StatusProxyAuthRequired {
		t.Fatalf("CONNECT with another token got %d", got)
	}
	var env []byte
	waitUntil(t, "the link's env file", func() bool {
		env, _ = os.ReadFile(proxy.LinkEnvPath(link.ID))
		return strings.Contains(string(env), "GITHUB_TOKEN=")
	})
	if strings.Contains(string(env), "ghp_real") || !strings.Contains(string(env), "dp.mask.") {
		t.Fatalf("env file = %s", env)
	}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestProxyStatusReportsTheRunningProxy(t *testing.T) {
	home := t.TempDir()
	run := runCLI(t, home, "proxy", "status", "--json")
	var status map[string]any
	if err := json.Unmarshal([]byte(run.stdout), &status); err != nil || run.code != 0 {
		t.Fatalf("status exited %d: %s %s", run.code, run.stdout, run.stderr)
	}
	if status["running"] != false || status["default_unbound"] != "deny" || status["state_path"] != filepath.Join(proxyRoot(home), "proxy.yaml") {
		t.Fatalf("status with no proxy = %v", status)
	}

	address := freeAddress(t)
	child := startProxy(t, home, address)
	run = runCLI(t, home, "proxy", "status", "--json")
	status = nil
	if err := json.Unmarshal([]byte(run.stdout), &status); err != nil || run.code != 0 {
		t.Fatalf("status exited %d: %s %s", run.code, run.stdout, run.stderr)
	}
	if status["running"] != true || status["listen_address"] != address || status["pid"] != float64(child.Process.Pid) ||
		!strings.HasPrefix(fmt.Sprint(status["run"]), "r_") || status["events_path"] != filepath.Join(proxyRoot(home), "events.jsonl") {
		t.Fatalf("status with a proxy = %v", status)
	}
}

func TestProxyStopStopsTheRunningProxy(t *testing.T) {
	home := t.TempDir()
	if run := runCLI(t, home, "proxy", "stop"); run.code != 0 || !strings.Contains(run.stdout, "not running") {
		t.Fatalf("stop with no proxy exited %d: %s %s", run.code, run.stdout, run.stderr)
	}
	address := freeAddress(t)
	child := startProxy(t, home, address)
	exited := make(chan error, 1)
	go func() { exited <- child.Wait() }()
	if run := runCLI(t, home, "proxy", "stop"); run.code != 0 {
		t.Fatalf("stop exited %d: %s", run.code, run.stderr)
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy did not exit")
	}
	t.Setenv("HOME", home)
	if _, running, err := proxy.ReadLock(); err != nil || running {
		t.Fatalf("after stop the lock is held: %v, %v", running, err)
	}
}

func TestProxyBindingsSyncsOneAddedConfig(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	api.setSecret("web", "dev", "NEW_TOKEN", "new")
	t.Setenv("HOME", home)

	run := runCLI(t, home, "proxy", "bindings", "web/dev", "--api-host", server.URL)
	if run.code != 0 || !strings.Contains(run.stdout+run.stderr, "Added: NEW_TOKEN") {
		t.Fatalf("bindings exited %d: %s %s", run.code, run.stdout, run.stderr)
	}
	policy, _ := os.ReadFile(proxy.ConfigPolicyPath("cfg-web-dev"))
	if !strings.Contains(string(policy), "NEW_TOKEN") {
		t.Fatalf("policy file = %s", policy)
	}
	if last := api.secretRequests[len(api.secretRequests)-1]; !strings.HasSuffix(last, " dp.st.dev.svca") {
		t.Fatalf("bindings read the secrets with %q, want the config's service token", last)
	}
	for _, flag := range []string{"--project", "--config", "--proxy-config"} {
		if run := runCLI(t, home, "proxy", "bindings", "web/dev", flag, "x"); run.code == 0 || !strings.Contains(run.stderr, "unknown flag") {
			t.Errorf("bindings %s exited %d: %s", flag, run.code, run.stderr)
		}
	}
	if run := runCLI(t, home, "proxy", "bindings", "web/stg"); run.code == 0 || !strings.Contains(run.stderr, "has not been added") {
		t.Errorf("bindings for a config not added exited %d: %s", run.code, run.stderr)
	}
}

func TestProxyStartReadsTheConfigOnce(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	api.mu.Lock()
	before := len(api.secretRequests)
	api.mu.Unlock()
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	link := readState(t, home).Links[0]
	waitUntil(t, "the link's env file", func() bool {
		env, _ := os.ReadFile(proxy.LinkEnvPath(link.ID))
		return strings.Contains(string(env), "GITHUB_TOKEN=")
	})
	api.mu.Lock()
	reads := len(api.secretRequests) - before
	api.mu.Unlock()
	if reads != 1 {
		t.Fatalf("proxy start read the config's secrets %d times", reads)
	}
}

func TestProxyStartWritesItsEvents(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	t.Setenv("HOME", home)
	info, _, err := proxy.ReadLock()
	if err != nil {
		t.Fatal(err)
	}
	types := map[string]bool{}
	var started map[string]any
	waitUntil(t, "proxy_started and config_added in events.jsonl", func() bool {
		data, _ := os.ReadFile(proxy.EventsPath())
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var ev map[string]any
			if json.Unmarshal([]byte(line), &ev) != nil || ev["v"] != float64(1) || ev["run"] != info.Run {
				continue
			}
			types[ev["type"].(string)] = true
			if ev["type"] == "proxy_started" {
				started = ev
			}
		}
		return types["proxy_started"] && types["config_added"]
	})
	// The app tells which CLI is running from proxy_started.
	if started["version"] != version.ProgramVersion {
		t.Errorf("proxy_started = %v, want version %q", started, version.ProgramVersion)
	}
	data, _ := os.ReadFile(proxy.EventsPath())
	if strings.Contains(string(data), "ghp_real") || strings.Contains(string(data), "dp.mask.") {
		t.Fatalf("events.jsonl holds a value or a placeholder:\n%s", data)
	}
	if info, err := os.Stat(proxy.EventsPath()); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("events.jsonl: %v, %v", info, err)
	}
	humanLog, _ := os.ReadFile(proxy.LogPath())
	if !strings.Contains(string(humanLog), "[audit]") {
		t.Fatalf("proxy.log has no event lines:\n%s", humanLog)
	}
}

func TestProxyEventsPrintsTheRunningProxysEvents(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	t.Setenv("HOME", home)
	// An earlier run's event, which the current run's replay leaves out.
	if err := proxy.WriteFileAtomic(proxy.EventsPath(), []byte(`{"v":1,"seq":1,"ts":"2026-11-30T00:00:00.000000Z","run":"r_00000000","type":"proxy_stopped"}`+"\n")); err != nil {
		t.Fatal(err)
	}
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	info, _, _ := proxy.ReadLock()
	var out string
	waitUntil(t, "proxy events to print config_added", func() bool {
		run := runCLI(t, home, "proxy", "events", "--json")
		out = run.stdout
		return run.code == 0 && strings.Contains(out, `"type":"config_added"`)
	})
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil || ev["run"] != info.Run {
			t.Errorf("proxy events printed %q, want only run %s", line, info.Run)
		}
	}
}

// A config whose policy file does not load is left out at start with a
// config_not_added event, which is what the app reads, and its link still connects.
func TestProxyStartReportsAConfigItLeavesOut(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	t.Setenv("HOME", home)
	entry := readState(t, home).Configs[0]
	if err := proxy.WriteFileAtomic(proxy.ConfigPolicyPath(entry.ID), []byte("bindngs: {}\n")); err != nil {
		t.Fatal(err)
	}
	address := freeAddress(t)
	startProxy(t, home, address, "--api-host", server.URL)
	info, _, err := proxy.ReadLock()
	if err != nil {
		t.Fatal(err)
	}
	var notAdded map[string]any
	waitUntil(t, "config_not_added in events.jsonl", func() bool {
		data, _ := os.ReadFile(proxy.EventsPath())
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var ev map[string]any
			if json.Unmarshal([]byte(line), &ev) == nil && ev["run"] == info.Run && ev["type"] == "config_not_added" {
				notAdded = ev
				return true
			}
		}
		return false
	})
	if notAdded["config"] != entry.ID || notAdded["label"] != "web/dev" ||
		!strings.Contains(fmt.Sprint(notAdded["reason"]), proxy.ConfigPolicyPath(entry.ID)) {
		t.Fatalf("config_not_added = %v, want web/dev with a reason that names its policy file", notAdded)
	}
	if status := connectStatus(t, address, readState(t, home).Links[0].Token); status != http.StatusOK {
		t.Fatalf("the left-out config's link got %d on CONNECT", status)
	}
}

// proxy start syncs the binding stubs of each config it serves, so a secret added in
// Doppler since configs add gets a stub to set a host on.
func TestProxyStartSyncsTheBindingStubs(t *testing.T) {
	api, server := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_real"})
	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	api.setSecret("web", "dev", "STRIPE_KEY", "sk_real")
	startProxy(t, home, freeAddress(t), "--api-host", server.URL)
	t.Setenv("HOME", home)
	policy, err := os.ReadFile(proxy.ConfigPolicyPath(readState(t, home).Configs[0].ID))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(policy), "STRIPE_KEY") {
		t.Fatalf("the policy file has no stub for STRIPE_KEY:\n%s", policy)
	}
}
