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
	"os"
	"strconv"

	"github.com/xtls/xray-core/common/platform"
	"golang.org/x/sys/unix"
	"localhost/client/go/outline/platerrors"
)

// The core takes the tunnel handle from the environment. On Android os.Setenv also changes the
// environment of the C library, which other threads of the app may read at that moment: a rare crash,
// and no lock of ours can stop them. So the value is set once per process. It names a handle number of
// our own, and each Start puts its tunnel behind that number.
//
// If the core ever closed this number itself, tunnelSlot could overwrite a handle of somebody else.
// The pinned core does so only when it cannot make a handle non-blocking. Look at its NewTun at a bump.
//
// All of it is guarded by mu.
var (
	tunnelSlot = -1 // the number the core is told
	emptySlot  = -1 // /dev/null, what stands behind tunnelSlot between two starts
)

var errBadHandle = platerrors.PlatformError{Code: platerrors.InternalError, Message: "invalid tunnel handle"}

// lendTunnel puts the tunnel behind the number the core reads.
func lendTunnel(tunFd int) error {
	if err := reserveSlot(); err != nil {
		return err
	}
	if tunFd == tunnelSlot || tunFd == emptySlot {
		return errBadHandle // the caller's handle was closed, and its number is ours by now
	}
	return fillSlot(tunFd)
}

// takeTunnelBack is called when the core has its own duplicate: a second one would keep the tunnel
// open after its owner has closed it.
func takeTunnelBack() {
	_ = fillSlot(emptySlot) // both numbers are open, it has no reason to fail
}

func reserveSlot() error {
	if tunnelSlot >= 0 {
		return nil
	}
	empty, err := unix.Open(os.DevNull, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	slot, err := unix.FcntlInt(uintptr(empty), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		unix.Close(empty)
		return err
	}
	if err := os.Setenv(platform.TunFdKey, strconv.Itoa(slot)); err != nil {
		unix.Close(slot)
		unix.Close(empty)
		return err
	}
	emptySlot, tunnelSlot = empty, slot
	return nil
}

func fillSlot(fd int) error {
	for {
		if err := unix.Dup2(fd, tunnelSlot); err != unix.EINTR {
			unix.CloseOnExec(tunnelSlot)
			return err
		}
	}
}
