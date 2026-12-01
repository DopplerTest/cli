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
	"strings"
)

// Keychain is the login keychain of a macOS user, reached through the security tool.
//
// Tools built with Go, such as gh, go and terraform, read no certificate variable on
// macOS. They trust what the system trusts, so they accept the proxy's certificates
// only once the proxy's CA is a trusted root in the keychain. That trust is the user's
// for every program, and it stays after the run that added it.
type Keychain struct {
	// GOOS is the system this process runs on. Only darwin has a keychain.
	GOOS string
	// Security runs the security tool with the arguments. It returns what the tool
	// printed, and an error when the tool did not exit with 0.
	Security func(args ...string) ([]byte, error)
}

// CATrust is what a run knows when it asks for the proxy's CA to be trusted.
type CATrust struct {
	// OnTerminal says someone is there to answer the prompt macOS shows.
	OnTerminal bool
	// Disabled says the user asked for the keychain to be left alone.
	Disabled bool
	// Announce tells the user what the prompt is for. It is called right before the
	// prompt, and not at all when there is none.
	Announce func()
}

// TrustCA makes the CA in the file a trusted root of the login keychain, unless the
// system already trusts it. It reports whether it added the CA. Off macOS, without a
// terminal and when disabled it does nothing.
//
// The CA is trusted under two policies, ssl for TLS and basic for a plain check of a
// chain. With no policy named it would be a root for every use, code signing included,
// while its private key lies in the agent's data directory.
func (k Keychain) TrustCA(caPath string, trust CATrust) (bool, error) {
	if k.GOOS != "darwin" || !trust.OnTerminal || trust.Disabled {
		return false, nil
	}
	// verify-cert exits with 0 only for a certificate the system trusts, and asks the
	// user nothing. It is asked under basic, because under ssl it takes the certificate
	// for a server's and refuses any CA, trusted or not.
	if _, err := k.Security("verify-cert", "-c", caPath, "-p", "basic"); err == nil {
		return false, nil
	}
	keychain, err := k.loginKeychain()
	if err != nil {
		return false, err
	}
	trust.Announce()
	if output, err := k.Security("add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-p", "basic", "-k", keychain, caPath); err != nil {
		return false, securityError(err, output)
	}
	return true, nil
}

// loginKeychain returns the path of the user's login keychain, which the tool prints in
// quotes after some spaces.
func (k Keychain) loginKeychain() (string, error) {
	output, err := k.Security("login-keychain")
	if err != nil {
		return "", securityError(err, output)
	}
	path := strings.Trim(strings.TrimSpace(string(output)), `"`)
	if path == "" {
		return "", errors.New("the security tool named no login keychain")
	}
	return path, nil
}

// securityError adds what the tool printed to its error, which alone is an exit code.
func securityError(err error, output []byte) error {
	if printed := strings.TrimSpace(string(output)); printed != "" {
		return fmt.Errorf("%w: %s", err, printed)
	}
	return err
}

// ProxyCAName is the common name of the CA the proxy makes.
const ProxyCAName = "Doppler Agent Proxy CA"

// UntrustCA removes every certificate named name from the login keychain, with the
// trust settings it carries, and returns the SHA-256 hash of each one it removed. Every
// copy goes, so a CA made again after its files were deleted is removed with the old.
func (k Keychain) UntrustCA(name string) ([]string, error) {
	if k.GOOS != "darwin" {
		return nil, nil
	}
	keychain, err := k.loginKeychain()
	if err != nil {
		return nil, err
	}
	held, err := k.Security("find-certificate", "-a", "-c", name, "-Z", keychain)
	if err != nil {
		// The tool fails when no certificate has the name. Any other failure, such as a
		// timeout, is not proof that the CA is gone.
		if strings.Contains(string(held), "could not be found") {
			return nil, nil
		}
		return nil, securityError(err, held)
	}
	var removed []string
	for _, block := range strings.Split(string(held), "SHA-256 hash: ")[1:] {
		hash, rest, _ := strings.Cut(block, "\n")
		// -c matches part of a name, so only a certificate with exactly this name goes.
		if !strings.Contains(rest, `"labl"<blob>="`+name+`"`) && !strings.Contains(rest, `"alis"<blob>="`+name+`"`) {
			continue
		}
		hash = strings.TrimSpace(hash)
		if output, err := k.Security("delete-certificate", "-Z", hash, "-t", keychain); err != nil {
			return removed, securityError(err, output)
		}
		removed = append(removed, hash)
	}
	return removed, nil
}
