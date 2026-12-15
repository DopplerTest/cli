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
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func eventJSON(run string, seq int, typ string) string {
	return fmt.Sprintf(`{"v":1,"seq":%d,"ts":"2026-12-01T00:00:00.000000Z","run":%q,"type":%q}`, seq, run, typ)
}

// lockedBuffer is a buffer StreamEvents writes to while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestStreamEventsReplaysTheRun(t *testing.T) {
	useTempHome(t)
	rotated := eventJSON("r_b", 1, "proxy_started") + "\n"
	live := eventJSON("r_a", 9, "injected") + "\n" + "2026/12/01 forged text line\n" + eventJSON("r_b", 2, "config_added") + "\n" + `{"v":1,"seq":3,"run":"r_b","ty`
	if err := WriteFileAtomic(EventsPath()+".0", []byte(rotated)); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(EventsPath(), []byte(live)); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := StreamEvents(context.Background(), "r_b", false, &out, time.Millisecond); err != nil {
		t.Fatal(err)
	}
	want := eventJSON("r_b", 1, "proxy_started") + "\n" + eventJSON("r_b", 2, "config_added") + "\n"
	if out.String() != want {
		t.Fatalf("replay =\n%s\nwant\n%s", out.String(), want)
	}
	if got := LastRun(); got != "r_b" {
		t.Fatalf("LastRun() = %q", got)
	}
}

func TestStreamEventsFollowsThroughARotation(t *testing.T) {
	useTempHome(t)
	if err := WriteFileAtomic(EventsPath(), []byte(eventJSON("r_b", 1, "proxy_started")+"\n"+`{"v":1,"seq":2,"run":"r_b",`)); err != nil {
		t.Fatal(err)
	}
	out := &lockedBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- StreamEvents(ctx, "r_b", true, out, 5*time.Millisecond) }()

	appendTo := func(path, text string) {
		f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "the replay", func() bool { return strings.Count(out.String(), "\n") == 1 })
	appendTo(EventsPath(), `"type":"config_added"}`+"\n")
	waitFor(t, "the completed line", func() bool { return strings.Count(out.String(), "\n") == 2 })
	if err := os.Rename(EventsPath(), EventsPath()+".0"); err != nil {
		t.Fatal(err)
	}
	// A writer that held the file before the rotation adds a line to it after the
	// reader has polled the moved file a few times, before the new file appears.
	time.Sleep(50 * time.Millisecond)
	appendTo(EventsPath()+".0", eventJSON("r_b", 3, "injected")+"\n")
	appendTo(EventsPath(), eventJSON("r_c", 1, "proxy_started")+"\n")
	waitFor(t, "the lines after the rotation", func() bool { return strings.Count(out.String(), "\n") == 4 })
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	for i, want := range []string{`"seq":1`, `"type":"config_added"`, `"seq":3`, `"run":"r_c"`} {
		if !strings.Contains(lines[i], want) {
			t.Errorf("line %d = %s, want %s", i, lines[i], want)
		}
	}
}

func TestOverProtectionBudgetReadsTheConfigsLastEvent(t *testing.T) {
	useTempHome(t)
	notAdded := func(run, config, reason string) string {
		return fmt.Sprintf(`{"v":1,"seq":1,"run":%q,"type":"config_not_added","config":%q,"reason":%q}`, run, config, reason)
	}
	added := func(run, config string) string {
		return fmt.Sprintf(`{"v":1,"seq":1,"run":%q,"type":"config_added","config":%q}`, run, config)
	}
	budget := `response protection failed for its 1 values, the largest "BIG" (1048576 value bytes): session credential protection matcher budget exhausted; restart the proxy`
	lines := []string{
		notAdded("r_a", "cfg-old", budget),
		notAdded("r_b", "cfg-big", budget),
		notAdded("r_b", "cfg-file", "policy file does not load"),
		notAdded("r_b", "cfg-fixed", budget),
		added("r_b", "cfg-fixed"),
		notAdded("r_b", "cfg-now-file", budget),
		notAdded("r_b", "cfg-now-file", "policy file does not load"),
	}
	if err := WriteFileAtomic(EventsPath(), []byte(strings.Join(lines, "\n")+"\n")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		config string
		want   bool
	}{
		{"cfg-big", true},
		{"cfg-old", false},      // left out by an earlier run
		{"cfg-file", false},     // left out for another reason
		{"cfg-fixed", false},    // served since
		{"cfg-now-file", false}, // left out for another reason since
		{"cfg-unknown", false},  // no event at all
	} {
		if got := OverProtectionBudget("r_b", c.config); got != c.want {
			t.Errorf("OverProtectionBudget(r_b, %s) = %v, want %v", c.config, got, c.want)
		}
	}
}
