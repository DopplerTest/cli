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

// Package proxy is the CLI's side of the Doppler Agent Proxy: its state files, the
// Doppler secret source and the policy it serves. The proxy itself is the library in
// the github.com/DopplerTest/agent-proxy module, which proxy start runs.
package proxy

import (
	"context"
	"io"

	"github.com/DopplerHQ/cli/pkg/version"
	agentproxy "github.com/DopplerTest/agent-proxy"
)

// Server is the proxy that proxy start runs.
type Server interface {
	Start(ctx context.Context) error
}

// Options is what proxy start hands to NewServer.
type Options struct {
	ListenAddr string
	// MaskKey is the 32-byte key placeholders are derived from.
	MaskKey []byte
	// Policy is the policy at startup: the configs served and the links that connect.
	Policy        agentproxy.Policy
	DataDir       string
	LogWriter     io.Writer
	UpstreamProxy string
	// AllowPrivateEgress lets the proxy connect to loopback and private-network
	// addresses, for local development against a local upstream.
	AllowPrivateEgress bool
	// Events receives the proxy's events. RunID names this run, which a one-time
	// grant has to name to be honored.
	Events agentproxy.EventSink
	RunID  string
}

// The proxy library takes a change of policy in place, so proxy start can reload a
// saved change without a restart.
var _ Reloader = (*agentproxy.Server)(nil)

// NewServer builds the proxy library's server from opts.
func NewServer(opts Options) (Server, error) {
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
		Version:            version.ProgramVersion,
	})
}
