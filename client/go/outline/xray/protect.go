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
	"strings"
	"sync"
	"syscall"

	"github.com/xtls/xray-core/transport/internet"
	"golang.org/x/sys/unix"
	"localhost/client/go/outline"
)

var hookOnce sync.Once

// registerProtectHook sends every socket the core dials (TCP, UDP and its own DNS) through the
// protector the VPN service has installed. The core keeps hooks for ever, so it is done once; the
// protector itself is asked anew for each socket.
func registerProtectHook() {
	hookOnce.Do(func() {
		// It can only fail for a nil hook or a replaced dialer, and nobody replaces it.
		_ = internet.RegisterDialerController(protect)
	})
}

func protect(network, _ string, conn syscall.RawConn) error {
	ok := false
	if err := conn.Control(func(fd uintptr) { ok = outline.ProtectFD(int(fd)) }); err != nil {
		return err
	}
	if !ok {
		return errors.New("failed to protect socket from VPN")
	}
	if strings.HasPrefix(network, "tcp") {
		dialed.add(conn)
	}
	return nil
}

// dialed holds the TCP sockets of the core, for NetworkChanged and for the end of a run.
var dialed socketList

// minPrune keeps a short list from being searched at every dial.
const minPrune = 64

type socketList struct {
	mu      sync.Mutex
	conns   []syscall.RawConn
	pruneAt int
}

// add remembers conn. The closed ones leave the list each time it has doubled.
func (l *socketList) add(conn syscall.RawConn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.conns) >= max(l.pruneAt, minPrune) {
		var open []syscall.RawConn
		for _, c := range l.conns {
			if c.Control(func(uintptr) {}) == nil { // fails for a closed socket
				open = append(open, c)
			}
		}
		l.conns, l.pruneAt = open, 2*len(open)
	}
	l.conns = append(l.conns, conn)
}

// endAll ends every connection of the list. The owner still closes the socket itself. Control
// refuses a closed socket, so a handle number that somebody else has by now is never touched.
func (l *socketList) endAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, c := range l.conns {
		_ = c.Control(func(fd uintptr) { _ = unix.Shutdown(int(fd), unix.SHUT_RDWR) })
	}
	l.conns, l.pruneAt = nil, 0
}
