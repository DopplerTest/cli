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

// upstreamCAEnv names a PEM file the test engine trusts for upstream TLS, so the proxy
// reaches a local HTTPS server without that server's certificate in a keychain.
const upstreamCAEnv = "PROXY_E2E_UPSTREAM_CA"

// The test binary is also the CLI the tests run, so this engine exists only there.
func init() {
	proxy.Register("e2e-upstream", func(opts proxy.Options) (proxy.Engine, error) {
		pool := x509.NewCertPool()
		if data, err := os.ReadFile(os.Getenv(upstreamCAEnv)); err == nil {
			pool.AppendCertsFromPEM(data)
		}
		return agentproxy.New(agentproxy.Config{
			ListenAddr:         opts.ListenAddr,
			MaskKey:            opts.MaskKey,
			Policy:             opts.Policy,
			DataDir:            opts.DataDir,
			LogWriter:          opts.LogWriter,
			AllowPrivateEgress: opts.AllowPrivateEgress,
			Events:             opts.Events,
			RunID:              opts.RunID,
			UpstreamTLS:        &tls.Config{RootCAs: pool},
		})
	})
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
	startProxy(t, home, freeAddress(t), "--engine", "e2e-upstream", "--allow-private-egress", "--api-host", apiServer.URL)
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
