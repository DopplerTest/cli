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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DopplerHQ/cli/pkg/proxy"
	agentproxy "github.com/DopplerTest/agent-proxy"
)

// upstreamCAEnv names a PEM file the proxy trusts for upstream TLS, so it reaches a
// local HTTPS server without that server's certificate in a keychain.
const upstreamCAEnv = "PROXY_E2E_UPSTREAM_CA"

// The test binary is also the CLI the tests run, so a proxy it starts with
// upstreamCAEnv set trusts that file for upstream TLS, and only then. Every other
// setting is passed on as proxy start gives it.
func init() {
	newProxyServer = func(opts proxy.Options) (proxy.Server, error) {
		caPath := os.Getenv(upstreamCAEnv)
		if caPath == "" {
			return proxy.NewServer(opts)
		}
		pool := x509.NewCertPool()
		if data, err := os.ReadFile(caPath); err == nil {
			pool.AppendCertsFromPEM(data)
		}
		return agentproxy.New(agentproxy.Config{
			ListenAddr:         opts.ListenAddr,
			MaskKey:            opts.MaskKey,
			Policy:             opts.Policy,
			DataDir:            opts.DataDir,
			LogWriter:          opts.LogWriter,
			UpstreamProxy:      opts.UpstreamProxy,
			AllowPrivateEgress: opts.AllowPrivateEgress,
			Events:             opts.Events,
			RunID:              opts.RunID,
			UpstreamTLS:        &tls.Config{RootCAs: pool},
		})
	}
}

// echoServer is an HTTPS server that records the Authorization header of each request.
type echoServer struct {
	mu   sync.Mutex
	seen []string
}

func (e *echoServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	e.seen = append(e.seen, r.Header.Get("Authorization"))
	e.mu.Unlock()
	fmt.Fprintln(w, "ok")
}

func (e *echoServer) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.seen)
}

func (e *echoServer) last() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.seen) == 0 {
		return ""
	}
	return e.seen[len(e.seen)-1]
}

// TestProxyEndToEnd is the terminal path: add a config, start the proxy, run curl
// through it, then switch config with proxy use and run curl again, with no restart.
func TestProxyEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs curl")
	}
	api, apiServer := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev_value"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd_value"})

	echo := &echoServer{}
	upstream := httptest.NewTLSServer(echo)
	t.Cleanup(upstream.Close)
	caPath := filepath.Join(t.TempDir(), "upstream-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(upstreamCAEnv, caPath)

	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, apiServer.URL, "web", config, "--unbound", "trust-first-use"); run.code != 0 {
			t.Fatalf("configs add web/%s exited %d: %s", config, run.code, run.stderr)
		}
	}
	startProxy(t, home, freeAddress(t), "--allow-private-egress", "--api-host", apiServer.URL)
	link := readState(t, home).Links[0]
	envPath := proxy.LinkEnvPath(link.ID)
	waitUntil(t, "the web/dev env file", func() bool {
		env, _ := os.ReadFile(envPath)
		return strings.Contains(string(env), "GITHUB_TOKEN=")
	})

	// curl sends the placeholder from its environment. The echo server must see the
	// real value of the config the link uses. --noproxy "" sends a loopback request
	// through the proxy, which the run's NO_PROXY would otherwise keep off it.
	curl := func(step string) (sent string) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "sent")
		run := runCLIIn(t, home, home, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c",
			`printf %s "$GITHUB_TOKEN" > "$0" && curl -sS --fail --noproxy "" -H "Authorization: Bearer $GITHUB_TOKEN" "$1"`, out, upstream.URL+"/repos")
		if run.code != 0 {
			t.Fatalf("%s: proxy run -- curl exited %d: %s %s", step, run.code, run.stdout, run.stderr)
		}
		data, _ := os.ReadFile(out)
		return string(data)
	}

	sentDev := curl("web/dev")
	if !strings.HasPrefix(sentDev, "dp.mask.") {
		t.Fatalf("curl sent %q, want a placeholder", sentDev)
	}
	if got := echo.last(); got != "Bearer ghp_dev_value" {
		t.Fatalf("the echo server received %q, want web/dev's real value", got)
	}

	if run := runCLI(t, home, "proxy", "use", "web/prd"); run.code != 0 {
		t.Fatalf("proxy use exited %d: %s", run.code, run.stderr)
	}
	waitUntil(t, "the proxy to serve web/prd", func() bool {
		curlOut := filepath.Join(t.TempDir(), "probe")
		run := runCLIIn(t, home, home, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c",
			`curl -sS --fail --noproxy "" -H "Authorization: Bearer $GITHUB_TOKEN" "$1" > "$0"`, curlOut, upstream.URL+"/repos")
		return run.code == 0 && echo.last() == "Bearer ghp_prd_value"
	})
	sentPrd := curl("web/prd")
	if sentPrd != sentDev {
		t.Fatalf("the placeholder changed from %q to %q", sentDev, sentPrd)
	}
	if got := echo.last(); got != "Bearer ghp_prd_value" {
		t.Fatalf("after proxy use the echo server received %q, want web/prd's real value", got)
	}
}

// TestProxyEndToEndWithTwoLinkedDirectories links two directories to two configs with
// the same secret name. A process in each gets its own config's value, and a
// placeholder from one directory's env sent from the other is refused.
func TestProxyEndToEndWithTwoLinkedDirectories(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs curl")
	}
	api, apiServer := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev_value"})
	api.add("web", "prd", "cfg-web-prd", map[string]string{"GITHUB_TOKEN": "ghp_prd_value"})

	echo := &echoServer{}
	upstream := httptest.NewTLSServer(echo)
	t.Cleanup(upstream.Close)
	caPath := filepath.Join(t.TempDir(), "upstream-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(upstreamCAEnv, caPath)

	home := t.TempDir()
	for _, config := range []string{"dev", "prd"} {
		if run := addConfig(t, home, apiServer.URL, "web", config, "--unbound", "trust-first-use"); run.code != 0 {
			t.Fatalf("configs add web/%s exited %d: %s", config, run.code, run.stderr)
		}
	}
	startProxy(t, home, freeAddress(t), "--allow-private-egress", "--api-host", apiServer.URL)
	devDir, prdDir := linkedDir(t, "dev-site"), linkedDir(t, "prd-site")
	devLink := linkJSON(t, home, "proxy", "link", "web/dev", "--dir", devDir)
	prdLink := linkJSON(t, home, "proxy", "link", "web/prd", "--dir", prdDir)

	// send runs curl through proxy run in dir with token as the bearer, and returns the
	// HTTP status curl got and the GITHUB_TOKEN the process was given.
	send := func(dir, token string) (status, given string) {
		t.Helper()
		out := filepath.Join(t.TempDir(), "given")
		run := runCLIIn(t, home, dir, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c",
			`printf %s "$GITHUB_TOKEN" > "$0" && curl -sS --noproxy "" -o /dev/null -w "%{http_code}" -H "Authorization: Bearer ${2:-$GITHUB_TOKEN}" "$1"`,
			out, upstream.URL+"/repos", token)
		if run.code != 0 {
			t.Fatalf("proxy run -- curl in %s exited %d: %s %s", dir, run.code, run.stdout, run.stderr)
		}
		data, _ := os.ReadFile(out)
		return strings.TrimSpace(run.stdout), string(data)
	}

	status, devToken := send(devDir, "")
	if status != "200" || echo.last() != "Bearer ghp_dev_value" {
		t.Fatalf("in the web/dev directory curl got %s and the echo server received %q", status, echo.last())
	}
	status, prdToken := send(prdDir, "")
	if status != "200" || echo.last() != "Bearer ghp_prd_value" {
		t.Fatalf("in the web/prd directory curl got %s and the echo server received %q", status, echo.last())
	}
	if !strings.HasPrefix(devToken, "dp.mask.") || !strings.HasPrefix(prdToken, "dp.mask.") || devToken == prdToken {
		t.Fatalf("the directories were given %q and %q, want two different placeholders", devToken, prdToken)
	}

	seen := echo.count()
	if status, _ := send(prdDir, devToken); status != "403" {
		t.Fatalf("the web/dev placeholder sent from the web/prd directory got %s, want 403", status)
	}
	if echo.count() != seen {
		t.Fatalf("the refused request reached the server with %q", echo.last())
	}
	var denied map[string]any
	waitUntil(t, "a link_denied event", func() bool {
		data, _ := os.ReadFile(filepath.Join(proxyRoot(home), "events.jsonl"))
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, `"type":"link_denied"`) && json.Unmarshal([]byte(line), &denied) == nil {
				return true
			}
		}
		return false
	})
	if denied["link"] != prdLink.ID || denied["placeholder_link"] != devLink.ID || denied["config"] != "cfg-web-prd" {
		t.Fatalf("link_denied = %v, want the web/prd link refusing the web/dev link's placeholder", denied)
	}
}

// dopplerBehindProxy adds web/dev with secrets to a proxy in a new home folder that
// reaches an HTTPS fake Doppler API, starts the proxy, and waits for the link's env file.
func dopplerBehindProxy(t *testing.T, secrets map[string]string) (*fakeDoppler, *httptest.Server, string) {
	t.Helper()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs curl")
	}
	api := &fakeDoppler{configs: map[string]*fakeConfig{}}
	server := httptest.NewTLSServer(api)
	t.Cleanup(server.Close)
	api.add("web", "dev", "cfg-web-dev", secrets)
	caPath := filepath.Join(t.TempDir(), "api-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(upstreamCAEnv, caPath)

	home := t.TempDir()
	if run := addConfig(t, home, server.URL, "web", "dev", "--no-verify-tls"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	startProxy(t, home, freeAddress(t), "--allow-private-egress", "--api-host", server.URL, "--no-verify-tls")
	link := readState(t, home).Links[0]
	waitUntil(t, "the link's env file", func() bool {
		env, _ := os.ReadFile(proxy.LinkEnvPath(link.ID))
		return strings.Contains(string(env), "DOPPLER_TOKEN=")
	})
	return api, server, home
}

// childCallsDoppler runs curl through proxy run against the fake API's secrets
// endpoint with the child's DOPPLER_TOKEN, and returns that token, curl's exit code
// and the reply.
func childCallsDoppler(t *testing.T, home, apiURL string) (token string, code int, reply string) {
	t.Helper()
	dir := t.TempDir()
	tokenOut, replyOut := filepath.Join(dir, "token"), filepath.Join(dir, "reply")
	run := runCLIIn(t, home, home, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c",
		`printf %s "$DOPPLER_TOKEN" > "$0"; curl -sS --fail --noproxy "" -H "Authorization: Bearer $DOPPLER_TOKEN" "$2/v3/configs/config/secrets?marker=child" > "$1"`,
		tokenOut, replyOut, apiURL)
	tokenData, _ := os.ReadFile(tokenOut)
	replyData, _ := os.ReadFile(replyOut)
	return string(tokenData), run.code, string(replyData)
}

func TestProxyRunGivesTheChildAPlaceholderForTheServiceToken(t *testing.T) {
	api, server, home := dopplerBehindProxy(t, map[string]string{"GITHUB_TOKEN": "ghp_dev_value"})
	token, code, reply := childCallsDoppler(t, home, server.URL)
	if !strings.HasPrefix(token, "dp.mask.") {
		t.Fatalf("the child's DOPPLER_TOKEN is %q, want a placeholder", token)
	}
	if code != 0 {
		t.Fatalf("curl to the Doppler API through the proxy exited %d", code)
	}
	api.mu.Lock()
	var seen string
	for _, req := range api.secretRequests {
		if strings.Contains(req, "marker=child") {
			seen = req
		}
	}
	api.mu.Unlock()
	if !strings.HasSuffix(seen, " dp.st.dev.svca") {
		t.Fatalf("the API received %q, want the config's real service token", seen)
	}
	var body struct {
		Secrets map[string]struct {
			Computed string `json:"computed"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(reply), &body); err != nil {
		t.Fatalf("reply %q: %v", reply, err)
	}
	if got := body.Secrets["GITHUB_TOKEN"].Computed; !strings.HasPrefix(got, "dp.mask.") || strings.Contains(reply, "ghp_dev_value") {
		t.Fatalf("the reply reached the child with GITHUB_TOKEN = %q:\n%s", got, reply)
	}

	// A rotated token reaches the running proxy, and the same placeholder carries it.
	if run := runCLI(t, home, "proxy", "configs", "rotate", "web/dev", "--token", "dp.ct.login", "--api-host", server.URL, "--no-verify-tls"); run.code != 0 {
		t.Fatalf("configs rotate exited %d: %s", run.code, run.stderr)
	}
	waitUntil(t, "the API to receive the rotated token", func() bool {
		rotated, code, _ := childCallsDoppler(t, home, server.URL)
		if rotated != token {
			t.Fatalf("the placeholder changed from %q to %q", token, rotated)
		}
		api.mu.Lock()
		defer api.mu.Unlock()
		last := api.secretRequests[len(api.secretRequests)-1]
		return code == 0 && strings.Contains(last, "marker=child") && strings.HasSuffix(last, " dp.st.dev.svcb")
	})
}

// A config's own secret named DOPPLER_TOKEN wins over its service token.
func TestProxyRunGivesAConfigsOwnDopplerTokenSecret(t *testing.T) {
	api, server, home := dopplerBehindProxy(t, map[string]string{"DOPPLER_TOKEN": "dp.st.someone.elses"})
	token, code, _ := childCallsDoppler(t, home, server.URL)
	if !strings.HasPrefix(token, "dp.mask.") {
		t.Fatalf("the child's DOPPLER_TOKEN is %q, want the secret's placeholder", token)
	}
	if code == 0 {
		t.Fatal("the secret's placeholder reached the API, which its binding rules (none) do not allow")
	}
	api.mu.Lock()
	for _, req := range api.secretRequests {
		if strings.Contains(req, "marker=child") {
			t.Errorf("the API received the child's request: %q", req)
		}
	}
	api.mu.Unlock()
	t.Setenv("HOME", home)
	data, _ := os.ReadFile(proxy.EventsPath())
	if !strings.Contains(string(data), `"type":"service_token_shadowed"`) {
		t.Fatalf("no service_token_shadowed event:\n%s", data)
	}
	// The request reached the proxy and was refused under the secret's own rules, not as
	// the service token.
	if !strings.Contains(string(data), `"type":"binding_denied"`) || !strings.Contains(string(data), `"secret":"DOPPLER_TOKEN","method":"GET"`) {
		t.Fatalf("no binding_denied event for DOPPLER_TOKEN:\n%s", data)
	}
}

// A tool under proxy run that sends the Doppler API a Doppler token of its own, such
// as the login the CLI keeps, in place of the placeholder is refused by the proxy, and
// the request never reaches the API.
func TestProxyRefusesAnotherDopplerTokenAtTheAPI(t *testing.T) {
	api, server, home := dopplerBehindProxy(t, map[string]string{"GITHUB_TOKEN": "ghp_dev_value"})
	login := "dp.ct." + strings.Repeat("a1B2c3D4e5", 5)
	run := runCLIIn(t, home, home, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c",
		`curl -sS --fail --noproxy "" -H "Authorization: Bearer $0" "$1/v3/configs/config/secrets?marker=login"`,
		login, server.URL)
	if run.code == 0 {
		t.Fatalf("a request with another Doppler token went through: %s", run.stdout)
	}
	api.mu.Lock()
	for _, req := range api.secretRequests {
		if strings.Contains(req, "marker=login") {
			t.Errorf("the API received the request: %q", req)
		}
	}
	api.mu.Unlock()
	t.Setenv("HOME", home)
	data, _ := os.ReadFile(proxy.EventsPath())
	var refused bool
	for _, line := range strings.Split(string(data), "\n") {
		refused = refused || strings.Contains(line, `"type":"refused"`) && strings.Contains(line, `"reason":"doppler_token"`)
	}
	if !refused {
		t.Fatalf("no refused event with reason doppler_token:\n%s", data)
	}
}

// A host the user denied is refused with no approval, and a rule for it later takes it
// off the deny list and lets the request through.
func TestProxyRefusesADeniedHostUntilARuleAllowsIt(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("needs curl")
	}
	api, apiServer := newFakeDoppler(t)
	api.add("web", "dev", "cfg-web-dev", map[string]string{"GITHUB_TOKEN": "ghp_dev_value"})
	echo := &echoServer{}
	upstream := httptest.NewTLSServer(echo)
	t.Cleanup(upstream.Close)
	caPath := filepath.Join(t.TempDir(), "upstream-ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upstream.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(upstreamCAEnv, caPath)

	home := t.TempDir()
	if run := addConfig(t, home, apiServer.URL, "web", "dev"); run.code != 0 {
		t.Fatalf("configs add exited %d: %s", run.code, run.stderr)
	}
	startProxy(t, home, freeAddress(t), "--allow-private-egress", "--api-host", apiServer.URL)
	link := readState(t, home).Links[0]
	waitUntil(t, "the web/dev env file", func() bool {
		env, _ := os.ReadFile(proxy.LinkEnvPath(link.ID))
		return strings.Contains(string(env), "GITHUB_TOKEN=")
	})
	host := strings.Split(strings.TrimPrefix(upstream.URL, "https://"), ":")[0]
	curl := func(path string) int {
		return runCLIIn(t, home, home, nil, "proxy", "run", "--no-ca-trust", "--", "sh", "-c",
			`curl -sS --fail --noproxy "" -H "Authorization: Bearer $GITHUB_TOKEN" "$0"`, upstream.URL+path).code
	}
	eventsFor := func(path string) []string {
		t.Helper()
		data, _ := os.ReadFile(filepath.Join(home, ".doppler", "proxy", "events.jsonl"))
		var lines []string
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, `"path":"`+path+`"`) {
				lines = append(lines, line)
			}
		}
		return lines
	}

	if run := runCLI(t, home, "proxy", "rules", "deny", "web/dev", "GITHUB_TOKEN", "--host", host); run.code != 0 {
		t.Fatalf("rules deny exited %d: %s", run.code, run.stderr)
	}
	waitUntil(t, "the proxy to refuse the denied host", func() bool {
		curl("/denied")
		for _, line := range eventsFor("/denied") {
			if strings.Contains(line, `"type":"refused"`) && strings.Contains(line, `"reason":"denied"`) {
				return true
			}
		}
		return false
	})
	if echo.last() != "" {
		t.Fatalf("the upstream received %q from a denied request", echo.last())
	}
	if code := curl("/denied-again"); code == 0 {
		t.Fatal("a second request to the denied host went through")
	}
	for _, line := range eventsFor("/denied-again") {
		if strings.Contains(line, `"type":"binding_denied"`) {
			t.Fatalf("a denied request asked for an approval: %s", line)
		}
	}

	run := runCLI(t, home, "proxy", "rules", "add", "web/dev", "GITHUB_TOKEN", "--host", host)
	if run.code != 0 || !strings.Contains(run.stdout, "No longer denied: GITHUB_TOKEN at "+host) {
		t.Fatalf("rules add exited %d and printed %q %s", run.code, run.stdout, run.stderr)
	}
	waitUntil(t, "the allowed request to reach the upstream", func() bool {
		return curl("/allowed") == 0 && echo.last() == "Bearer ghp_dev_value"
	})
}
