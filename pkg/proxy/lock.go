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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// errLockHeld is what tryLock returns when another open file holds the lock.
var errLockHeld = errors.New("lock held")

// WithWriteLock runs fn while holding the short lock that every writer of proxy.yaml
// and the policy files takes. fn reads the file again, changes it and saves it, so two
// commands that change the same file both take effect.
func WithWriteLock(fn func() error) error {
	f, err := openLockFile(WriteLockPath())
	if err != nil {
		return err
	}
	defer f.Close()
	if err := lockFile(f, true); err != nil {
		return fmt.Errorf("unable to lock %s: %w", WriteLockPath(), err)
	}
	defer unlockFile(f)
	return fn()
}

// LockInfo is what proxy.lock holds while a proxy runs.
type LockInfo struct {
	PID           int    `json:"pid"`
	ListenAddress string `json:"listen_address"`
	Version       string `json:"version"`
	StartedAt     string `json:"started_at"`
	Run           string `json:"run"`
}

// RunLock is the one proxy's hold on proxy.lock.
type RunLock struct {
	f *os.File
}

// AlreadyRunningError is returned when another proxy holds the run lock.
type AlreadyRunningError struct {
	Info LockInfo
}

func (e *AlreadyRunningError) Error() string {
	if e.Info.PID == 0 {
		return "a proxy is already running"
	}
	return fmt.Sprintf("a proxy is already running on %s (PID %d)", e.Info.ListenAddress, e.Info.PID)
}

// AcquireLock takes the run lock and keeps it until Release, so only one proxy runs.
// It returns an *AlreadyRunningError when another proxy holds it.
//
// ReadLock holds the lock for a moment to find out whether a proxy holds it, so a lock
// that is held is tried again for lockSettle before it counts as another proxy. What
// an earlier run left in the file is emptied, so no reader takes its PID for this run's.
func AcquireLock() (*RunLock, error) {
	f, err := openLockFile(RunLockPath())
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(lockSettle)
	for {
		err = lockFile(f, false)
		if !errors.Is(err, errLockHeld) || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		f.Close()
		if errors.Is(err, errLockHeld) {
			info, _ := readLockInfo(RunLockPath())
			return nil, &AlreadyRunningError{Info: info}
		}
		return nil, err
	}
	if err := f.Truncate(0); err != nil {
		unlockFile(f)
		f.Close()
		return nil, err
	}
	return &RunLock{f: f}, nil
}

// lockSettle is how long a held run lock with nothing written in it yet is waited on:
// a reader probing it, or a proxy that has just started.
const lockSettle = 500 * time.Millisecond

// Write records info in the lock file for status and the app to read.
func (l *RunLock) Write(info LockInfo) error {
	data, err := json.Marshal(info)
	if err != nil {
		return err
	}
	if err := l.f.Truncate(0); err != nil {
		return err
	}
	if _, err := l.f.WriteAt(append(data, '\n'), 0); err != nil {
		return err
	}
	return l.f.Sync()
}

// Release empties the lock file and lets another proxy start.
func (l *RunLock) Release() {
	_ = l.f.Truncate(0)
	unlockFile(l.f)
	l.f.Close()
}

// ReadLock reports whether a proxy holds the run lock, and what it wrote there. A
// lock file that exists while nobody holds the lock is a proxy that has exited.
func ReadLock() (LockInfo, bool, error) {
	f, err := os.OpenFile(RunLockPath(), os.O_RDWR, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		return LockInfo{}, false, nil
	}
	if err != nil {
		return LockInfo{}, false, err
	}
	defer f.Close()
	deadline := time.Now().Add(lockSettle)
	for {
		if err := lockFile(f, false); err == nil {
			unlockFile(f)
			return LockInfo{}, false, nil
		} else if !errors.Is(err, errLockHeld) {
			return LockInfo{}, false, err
		}
		info, err := readLockInfo(RunLockPath())
		// An empty file is a proxy that has not written its details yet, or another
		// reader holding the lock for a moment.
		if (err == nil && info.PID != 0) || time.Now().After(deadline) {
			return info, true, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// WaitForUnlock waits until no proxy holds the run lock, or timeout passes.
func WaitForUnlock(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if _, running, err := ReadLock(); err == nil && !running {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func readLockInfo(path string) (LockInfo, error) {
	var info LockInfo
	data, err := os.ReadFile(path)
	if err != nil {
		return info, err
	}
	if len(data) == 0 {
		return info, nil
	}
	err = json.Unmarshal(data, &info)
	return info, err
}

func openLockFile(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
