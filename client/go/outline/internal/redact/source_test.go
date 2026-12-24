// The server address must never reach the log of the phone. This looks at the source: a log attribute that holds an
// error goes through this package, everywhere in the code that is built into the mobile library.

package redact

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var errAttribute = regexp.MustCompile(`"(?:err|error|cause)",\s*([^,)\n]+)`)

// Errors that cannot hold an address: closing the interface of the phone, the path of a config folder, JSON of our own.
var withoutAddress = []string{
	`"failed to close an already existing tun device"`,
	`"failed to get user config dir"`,
	`"failed to marshal VPN connection"`,
}

func plainErrors(source string) []string {
	var found []string
	for _, line := range strings.Split(source, "\n") {
		code := strings.TrimSpace(line)
		if strings.HasPrefix(code, "//") {
			continue
		}
		known := false
		for _, message := range withoutAddress {
			known = known || strings.Contains(code, message)
		}
		for _, match := range errAttribute.FindAllStringSubmatch(code, -1) {
			if !known && !strings.HasPrefix(match[1], "redact.") {
				found = append(found, code)
			}
		}
	}
	return found
}

func TestLoggedErrorsAreRedactedInTheSource(t *testing.T) {
	redacted := 0
	err := filepath.WalkDir("../..", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := entry.Name()
		if entry.IsDir() {
			if name == "electron" || name == "redact" {
				return filepath.SkipDir
			}
			return nil
		}
		// The files for Linux and Windows are not in the mobile library.
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") ||
			strings.HasSuffix(name, "_linux.go") || strings.HasSuffix(name, "_windows.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		redacted += strings.Count(string(source), "redact.Err(")
		for _, line := range plainErrors(string(source)) {
			t.Errorf("%s: write redact.Err(...), the error may name the server: %s", path, line)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if redacted < 10 {
		t.Fatalf("the walk saw only %d calls of redact.Err: is this the right folder?", redacted)
	}
}

func TestTheSourceCheckSeesAPlainError(t *testing.T) {
	for source, want := range map[string]int{
		`slog.Warn("x", "err", d.tcpErr)`:                                         1,
		`logParams = append(logParams, "cause", cause)`:                           1,
		`slog.Warn("x", "err", redact.Err(d.tcpErr))`:                             0,
		`// slog.Warn("x", "err", d.tcpErr)`:                                      0,
		`slog.Warn("failed to close an already existing tun device", "err", err)`: 0,
	} {
		if got := len(plainErrors(source)); got != want {
			t.Errorf("%s: found %d, want %d", source, got, want)
		}
	}
}
