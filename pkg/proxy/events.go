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
	"io"
	"maps"

	"github.com/DopplerHQ/cli/pkg/version"
	agentproxy "github.com/DopplerTest/agent-proxy"
)

// The event types the CLI emits or reads, as the event contract names them.
const (
	// eventProxyStarted is the event the proxy library emits once it listens.
	eventProxyStarted = "proxy_started"
	// eventConfigNotAdded is a config the proxy cannot serve, such as one whose
	// policy file does not load.
	eventConfigNotAdded = "config_not_added"
	// eventRefreshFailed is a config that keeps serving what it had, because what it
	// would serve now cannot be loaded.
	eventRefreshFailed = "refresh_failed"
	// eventSecretSkipped is a secret name that gets no placeholder.
	eventSecretSkipped = "secret_skipped"
)

// invalidNameReason is the reason of a secret_skipped event for a name that cannot be
// an environment variable, which is left out of the config.
const invalidNameReason = "the name is not a valid environment variable name"

// OpenEventSink opens events.jsonl, which keeps earlier runs and rotates by size, and
// returns the sink a run reports its events to: one JSON line for each event there,
// for the app, and the same event as a line of humanLog, for people. Close the
// returned closer when the run ends.
func OpenEventSink(runID string, humanLog io.Writer) (agentproxy.EventSink, io.Closer, error) {
	events, err := OpenRotatingLog(EventsPath(), logMaxBytes, logKeep)
	if err != nil {
		return nil, nil, err
	}
	return teeSink{agentproxy.NewJSONLinesSink(events, runID), agentproxy.NewLogSink(humanLog)}, events, nil
}

// teeSink hands each event to every sink in it. It adds the CLI's version to
// proxy_started, which the library emits without one.
type teeSink []agentproxy.EventSink

func (t teeSink) Emit(ev agentproxy.Event) {
	if ev.Type == eventProxyStarted {
		fields := maps.Clone(ev.Fields)
		if fields == nil {
			fields = map[string]string{}
		}
		fields["version"] = version.ProgramVersion
		ev.Fields = fields
	}
	for _, s := range t {
		s.Emit(ev)
	}
}
