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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
)

// eventLine is the part of an event line StreamEvents reads.
type eventLine struct {
	V    int    `json:"v"`
	Run  string `json:"run"`
	Type string `json:"type"`
}

// parseEventLine returns the event a line holds, or false for a line that is not an
// event, such as text another process wrote into the file.
func parseEventLine(line []byte) (eventLine, bool) {
	var ev eventLine
	if json.Unmarshal(line, &ev) != nil || ev.V < 1 || ev.Type == "" || ev.Run == "" {
		return ev, false
	}
	return ev, true
}

// eventFiles are events.jsonl's rotated files, oldest first, then the live file.
func eventFiles() []string {
	var files []string
	for i := logKeep; i >= 0; i-- {
		files = append(files, EventsPath()+"."+strconv.Itoa(i))
	}
	return append(files, EventsPath())
}

// LastRun is the run of the last event in events.jsonl, or "" when there is none.
func LastRun() string {
	files := eventFiles()
	for i := len(files) - 1; i >= 0; i-- {
		data, err := os.ReadFile(files[i])
		if err != nil {
			continue
		}
		lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
		for j := len(lines) - 1; j >= 0; j-- {
			if ev, ok := parseEventLine(lines[j]); ok {
				return ev.Run
			}
		}
	}
	return ""
}

// StreamEvents writes to out every event of run, from the rotated files and the live
// one, one JSON line each. With follow it then writes each event added after that, of
// any run, through rotations, until ctx ends. Only whole lines are written, and a line
// that is not an event is dropped.
func StreamEvents(ctx context.Context, run string, follow bool, out io.Writer, interval time.Duration) error {
	files := eventFiles()
	for _, path := range files[:len(files)-1] {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		writeEvents(data, run, out)
	}
	live, err := os.Open(EventsPath())
	if errors.Is(err, os.ErrNotExist) && follow {
		live = nil
	} else if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	var pending []byte
	if live != nil {
		data, err := io.ReadAll(live)
		if err != nil {
			live.Close()
			return err
		}
		pending = writeEvents(data, run, out)
	}
	if !follow {
		if live != nil {
			live.Close()
		}
		return nil
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if live == nil {
			if f, err := os.Open(EventsPath()); err == nil {
				live, pending = f, nil
			}
		}
		if live != nil {
			data, err := io.ReadAll(live)
			if err != nil {
				live.Close()
				return err
			}
			pending = writeEvents(append(pending, data...), "", out)
			// A file moved aside by a rotation is read to its end, then the new
			// live file from its start. Until the new file is there, the moved one
			// is still read: a writer that had it open before the rotation may
			// add a last line to it. A line added after the new file appears is
			// not read.
			held, errHeld := live.Stat()
			now, errNow := os.Stat(EventsPath())
			rotated := errNow == nil && !os.SameFile(held, now)
			if errHeld != nil || rotated || (errNow != nil && !errors.Is(errNow, os.ErrNotExist)) {
				rest, _ := io.ReadAll(live)
				writeEvents(append(pending, rest...), "", out)
				live.Close()
				live, pending = nil, nil
				continue
			}
		}
		select {
		case <-ctx.Done():
			if live != nil {
				live.Close()
			}
			return nil
		case <-ticker.C:
		}
	}
}

// writeEvents writes the whole event lines of data to out, those of run when run is
// set, and returns the partial line at its end.
func writeEvents(data []byte, run string, out io.Writer) []byte {
	end := bytes.LastIndexByte(data, '\n')
	whole, rest := data[:end+1], data[end+1:]
	scanner := bufio.NewScanner(bytes.NewReader(whole))
	scanner.Buffer(make([]byte, 64*1024), 16<<20)
	w := bufio.NewWriter(out)
	for scanner.Scan() {
		line := scanner.Bytes()
		ev, ok := parseEventLine(line)
		if !ok || (run != "" && ev.Run != run) {
			continue
		}
		w.Write(line)
		w.WriteByte('\n')
	}
	w.Flush()
	return append([]byte(nil), rest...)
}

// protectionBudgetReason is part of the library's reason for a config whose values do
// not fit in what the proxy can protect in one session. The library gives that case no
// code of its own, so this text is what tells it apart.
const protectionBudgetReason = "session credential protection"

// OverProtectionBudget reports whether the proxy of run left config out because its
// values did not fit in what the proxy can protect in one session: the last
// config_not_added event of run for config says so, and no config_added came after it.
func OverProtectionBudget(run, config string) bool {
	quoted, err := json.Marshal(config)
	if err != nil {
		return false
	}
	needle := append([]byte(`"config":`), quoted...)
	files := eventFiles()
	for i := len(files) - 1; i >= 0; i-- {
		data, err := os.ReadFile(files[i])
		if err != nil {
			continue
		}
		lines := bytes.Split(bytes.TrimRight(data, "\n"), []byte("\n"))
		for j := len(lines) - 1; j >= 0; j-- {
			if !bytes.Contains(lines[j], needle) {
				continue
			}
			var ev struct {
				Run    string `json:"run"`
				Type   string `json:"type"`
				Config string `json:"config"`
				Reason string `json:"reason"`
			}
			if json.Unmarshal(lines[j], &ev) != nil || ev.Run != run || ev.Config != config {
				continue
			}
			switch ev.Type {
			case eventConfigAdded:
				return false
			case eventConfigNotAdded:
				return strings.Contains(ev.Reason, protectionBudgetReason)
			}
		}
	}
	return false
}
