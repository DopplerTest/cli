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

	agentproxy "github.com/DopplerTest/agent-proxy"
)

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

// teeSink hands each event to every sink in it.
type teeSink []agentproxy.EventSink

func (t teeSink) Emit(ev agentproxy.Event) {
	for _, s := range t {
		s.Emit(ev)
	}
}
