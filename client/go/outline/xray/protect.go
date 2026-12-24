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

package xray

import (
	"errors"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/xtls/xray-core/transport/internet"
	"localhost/client/go/outline"
)

var (
	hookOnce     sync.Once
	trialNoGuard atomic.Bool
)

// registerProtectHook sends every socket the core dials (TCP, UDP and its own DNS) through the
// protector the VPN service has installed. The core keeps hooks for ever, so it is done once; the
// protector itself is asked anew for each socket.
func registerProtectHook() {
	hookOnce.Do(func() {
		// It can only fail for a nil hook or a replaced dialer, and nobody replaces it.
		_ = internet.RegisterDialerController(protect)
	})
}

func protect(_, _ string, conn syscall.RawConn) error {
	if trialNoGuard.Load() {
		return nil
	}
	ok := false
	if err := conn.Control(func(fd uintptr) { ok = outline.ProtectFD(int(fd)) }); err != nil {
		return err
	}
	if !ok {
		return errors.New("failed to protect socket from VPN")
	}
	return nil
}

// SetTrialNoProtect switches the protection off for the control run of trial I-030.
// TRIAL ONLY: delete it before I-035 takes this branch.
func SetTrialNoProtect(off bool) {
	trialNoGuard.Store(off)
}
