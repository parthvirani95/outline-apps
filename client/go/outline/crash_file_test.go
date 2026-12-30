// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package outline

import (
	"bytes"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"localhost/client/go/outline/platerrors"
)

const (
	// The paths for SetCrashFile in the helper process, one call after the other.
	crashFilesEnv = "OUTLINE_TEST_CRASH_FILES"
	// What the helper process dies of: a key of deaths.
	crashReasonEnv = "OUTLINE_TEST_CRASH_REASON"
)

const (
	aPanic      = "panic: on purpose"
	aFatalError = "fatal error: sync: unlock of unlocked mutex"
)

// deaths are the ways to die, by the line that Go prints on standard error for each.
var deaths = map[string]func(){
	aPanic:      crashOnPurpose,
	aFatalError: unlockOnPurpose,
}

// TestCrashOnPurpose is no test: it is the helper process of the tests below, which has to die.
func TestCrashOnPurpose(t *testing.T) {
	paths, isHelper := os.LookupEnv(crashFilesEnv)
	if !isHelper {
		t.Skip("only the helper process of the other tests")
	}
	for path := range strings.SplitSeq(paths, "|") {
		if err := SetCrashFile(path); err != nil {
			t.Fatal(err) // it does not die then, and the test sees that
		}
	}
	die := deaths[os.Getenv(crashReasonEnv)]
	if die == nil {
		t.Fatal("no such way to die")
	}
	died := make(chan struct{})
	go die() // not on the goroutine of the test, which testing would catch first
	<-died
}

func crashOnPurpose() { panic("on purpose") }

func unlockOnPurpose() { new(sync.Mutex).Unlock() }

// crash lets a helper process die of a panic with these crash files.
func crash(t *testing.T, paths ...string) {
	t.Helper()
	crashOf(t, aPanic, paths...)
}

// crashOf lets a helper process die of reason, a key of deaths, with these crash files.
func crashOf(t *testing.T, reason string, paths ...string) {
	t.Helper()
	program, err := os.Executable()
	require.NoError(t, err)
	helper := exec.CommandContext(t.Context(), program, "-test.run=^TestCrashOnPurpose$", "-test.timeout=30s")
	helper.Env = append(os.Environ(), crashFilesEnv+"="+strings.Join(paths, "|"), crashReasonEnv+"="+reason)
	var stderr bytes.Buffer
	helper.Stderr = &stderr
	require.Error(t, helper.Run(), "the helper did not die")
	require.Contains(t, stderr.String(), reason)
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(content)
}

func TestSetCrashFile_TakesThePanic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.txt")
	crash(t, path)
	first := readFile(t, path)
	require.True(t, strings.HasPrefix(first, "panic: on purpose"), first)
	require.Contains(t, first, "outline.crashOnPurpose")
	require.Contains(t, first, "crash_file_test.go:")

	// Nobody has read the first one yet: it stays, and the next one comes behind it.
	crash(t, path)
	both := readFile(t, path)
	require.True(t, strings.HasPrefix(both, first))
	require.Equal(t, 2, strings.Count(both, "panic: on purpose"))
}

// The file holds where a fatal error happened, but not its reason: Go prints that before it copies into the file. The app
// relies on this to tell the two kinds of crash apart, so a version of Go that changes it must be noticed here.
func TestSetCrashFile_TakesTheStackOfAFatalErrorWithoutItsReason(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.txt")
	crashOf(t, aFatalError, path)
	content := readFile(t, path)
	require.True(t, strings.HasPrefix(strings.TrimSpace(content), "goroutine "), content)
	require.Contains(t, content, "outline.unlockOnPurpose")
	require.Contains(t, content, "crash_file_test.go:")

	const changed = "Go writes the reason of a fatal error differently now: correct the comment of SetCrashFile, and tell the app"
	require.NotContains(t, content, "panic:", changed)
	require.NotContains(t, content, "fatal error:", changed)
	require.NotContains(t, content, "unlocked mutex", changed)
}

func TestSetCrashFile_EmptyPathSwitchesOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.txt")
	crash(t, path, "")
	require.Empty(t, readFile(t, path))
}

func TestSetCrashFile_LastPathWins(t *testing.T) {
	dir := t.TempDir()
	before, after := filepath.Join(dir, "before.txt"), filepath.Join(dir, "after.txt")
	crash(t, before, after)
	require.Empty(t, readFile(t, before))
	require.Contains(t, readFile(t, after), "panic: on purpose")
}

func TestSetCrashFile_ErrorAndLogWithoutThePath(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() {
		slog.SetDefault(before)
		SetCrashFile("")
	})

	dir := filepath.Join(t.TempDir(), "nobody-knows")
	err := SetCrashFile(filepath.Join(dir, "crash.txt"))
	require.NotNil(t, err, "the folder is not there")
	require.Equal(t, platerrors.InternalError, err.Code)
	require.NotContains(t, err.Error(), "nobody-knows")

	require.NoError(t, os.Mkdir(dir, 0700))
	require.Nil(t, SetCrashFile(filepath.Join(dir, "crash.txt")))
	require.Nil(t, SetCrashFile(""))
	require.Empty(t, log.String())
}
