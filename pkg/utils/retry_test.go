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
package utils

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The wait before the next attempt ends with the context, and the last attempt's
// error is returned, so a caller's deadline bounds the retries too.
func TestRetryContextStopsWaitingWhenTheContextEnds(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	failed := errors.New("attempt failed")
	attempts := 0
	start := time.Now()
	err := RetryContext(ctx, 5, time.Second, func() error {
		attempts++
		return failed
	})
	if elapsed := time.Since(start); !errors.Is(err, failed) || attempts != 1 || elapsed > 500*time.Millisecond {
		t.Fatalf("RetryContext returned %v after %d attempts and %s, want the attempt's error soon after the context ends", err, attempts, elapsed)
	}
}

func TestRetryTriesAgainUntilAnAttemptSucceeds(t *testing.T) {
	attempts := 0
	err := Retry(3, time.Millisecond, func() error {
		attempts++
		if attempts < 3 {
			return errors.New("not yet")
		}
		return nil
	})
	if err != nil || attempts != 3 {
		t.Fatalf("Retry returned %v after %d attempts", err, attempts)
	}
}
