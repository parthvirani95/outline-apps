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

import "testing"

type recordingProtector struct {
	fds []int32
}

func (p *recordingProtector) Protect(fd int32) bool {
	p.fds = append(p.fds, fd)
	return true
}

func TestProtectControlCallsProtector(t *testing.T) {
	protector := &recordingProtector{}
	SetSocketProtector(protector)
	t.Cleanup(func() { SetSocketProtector(nil) })

	dialer := protectedNetDialer()
	conn, err := dialer.Dial("udp", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(protector.fds) == 0 {
		t.Fatal("protector was not called")
	}
}

type refusingProtector struct{}

func (refusingProtector) Protect(int32) bool { return false }

func TestProtectFD(t *testing.T) {
	t.Cleanup(func() { SetSocketProtector(nil) })

	SetSocketProtector(nil)
	if !ProtectFD(7) {
		t.Fatal("without a protector ProtectFD must return true")
	}

	protector := &recordingProtector{}
	SetSocketProtector(protector)
	if !ProtectFD(7) {
		t.Fatal("ProtectFD must return what the protector says")
	}
	if len(protector.fds) != 1 || protector.fds[0] != 7 {
		t.Fatalf("protector saw %v, want [7]", protector.fds)
	}

	SetSocketProtector(refusingProtector{})
	if ProtectFD(7) {
		t.Fatal("a refusal of the protector must come through")
	}
}
