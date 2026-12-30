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
	"errors"
	"io/fs"
	"os"
	"runtime/debug"

	"localhost/client/go/outline/platerrors"
)

// SetCrashFile lets Go write into the file at path when this process dies of a panic or a fatal error in Go. It covers the
// whole library, Outline and Xray. An empty path switches it off.
//
//   - A panic: "panic: <reason>" and the stacks.
//   - A fatal error (two goroutines in one map, unlock of an unlocked mutex, out of memory, stack overflow): ONLY the
//     stacks. Go 1.27 prints "fatal error: <reason>" before it begins to copy into this file, so that line is on standard
//     error and in Android's log, not in here. A file with text but without "panic:" is such a crash: report it too, with
//     its reason unknown.
//
// The file is made when it is not there. It is never emptied here: a later crash is added behind an earlier one, and who
// has read the file empties it. Empty it, do not delete it: Go keeps the file open, and a crash would go into the deleted
// one. When the file cannot be opened, the one before stays in use.
//
// The text can hold what the code was working with, a server address for example. The app cleans it before it goes anywhere.
//
// gomobile exports this function as Outline.setCrashFile in Java and OutlineSetCrashFile in Objective-C and Swift.
func SetCrashFile(path string) *platerrors.PlatformError {
	if path == "" {
		return crashFileError("failed to switch the crash file off", debug.SetCrashOutput(nil, debug.CrashOptions{}))
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if err != nil {
		return crashFileError("failed to open the crash file", err)
	}
	defer file.Close() // Go keeps a copy of its own
	return crashFileError("failed to set the crash file", debug.SetCrashOutput(file, debug.CrashOptions{}))
}

// crashFileError returns nil for no err, else an error without the path: the app logs errors.
func crashFileError(message string, err error) *platerrors.PlatformError {
	if err == nil {
		return nil
	}
	var withPath *fs.PathError
	if errors.As(err, &withPath) {
		err = withPath.Err
	}
	return &platerrors.PlatformError{
		Code:    platerrors.InternalError,
		Message: message,
		Cause:   platerrors.ToPlatformError(err),
	}
}
