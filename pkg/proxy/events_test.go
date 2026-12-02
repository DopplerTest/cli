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
	"encoding/json"
	"os"
	"strings"
	"testing"

	agentproxy "github.com/DopplerTest/agent-proxy"
)

// readEvents returns the events in events.jsonl, in order.
func readEvents(t *testing.T) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(EventsPath())
	if err != nil {
		t.Fatal(err)
	}
	var events []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("line %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

// Each event reaches both events.jsonl and the human log.
func TestEventSinkWritesEachEventToBothLogs(t *testing.T) {
	useTempHome(t)
	if err := os.MkdirAll(Root(), 0o700); err != nil {
		t.Fatal(err)
	}
	var human bytes.Buffer
	sink, closer, err := OpenEventSink("r_1", &human)
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string]string{"listen_address": "127.0.0.1:14322", "pid": "42"}
	sink.Emit(agentproxy.Event{Type: "proxy_started", Fields: fields})
	sink.Emit(agentproxy.Event{Type: "proxy_stopped"})
	closer.Close()

	events := readEvents(t)
	if len(events) != 2 {
		t.Fatalf("events = %v", events)
	}
	started := events[0]
	if started["type"] != "proxy_started" || started["listen_address"] != "127.0.0.1:14322" || started["pid"] != float64(42) {
		t.Errorf("proxy_started = %v, want the library's fields", started)
	}
	if events[1]["type"] != "proxy_stopped" {
		t.Errorf("events[1] = %v, want proxy_stopped", events[1])
	}
	if !strings.Contains(human.String(), "proxy started on 127.0.0.1:14322") {
		t.Errorf("log = %q", human.String())
	}
}
