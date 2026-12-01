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
	"io"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/DopplerHQ/cli/pkg/proxy"
)

func TestProxyUntrustRemovesEveryCertificateWithTheCAsName(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("the keychain is macOS only")
	}
	block := func(hash string) string {
		return "SHA-256 hash: " + hash + "\nattributes:\n    \"labl\"<blob>=\"" + proxy.ProxyCAName + "\"\n"
	}
	var calls [][]string
	saved := securityTool
	securityTool = func(args ...string) ([]byte, error) {
		calls = append(calls, args)
		switch args[0] {
		case "login-keychain":
			return []byte(`"/fake/login.keychain-db"`), nil
		case "find-certificate":
			return []byte(block("AAAA") + block("BBBB")), nil
		}
		return nil, nil
	}
	t.Cleanup(func() { securityTool = saved })

	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout = write
	proxyUntrustCmd.Run(proxyUntrustCmd, nil)
	os.Stdout = stdout
	write.Close()
	out, _ := io.ReadAll(read)

	var deleted []string
	for _, call := range calls {
		if call[0] == "delete-certificate" {
			deleted = append(deleted, call[2])
		}
	}
	if strings.Join(deleted, ",") != "AAAA,BBBB" {
		t.Fatalf("deleted %v, calls %q", deleted, calls)
	}
	for _, hash := range []string{"AAAA", "BBBB"} {
		if !strings.Contains(string(out), "SHA-256 "+hash) {
			t.Errorf("untrust did not print %s: %q", hash, out)
		}
	}
}
