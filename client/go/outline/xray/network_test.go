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
	"context"
	"io"
	"net"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// openThrough opens a connection through the core that stays open.
func openThrough(t *testing.T, to xnet.Destination) net.Conn {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	conn, err := core.Dial(ctx, instance, to)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

// echoes sends text over conn and waits at most 2 s for it to come back.
func echoes(conn net.Conn, text string) bool {
	if _, err := conn.Write([]byte(text)); err != nil {
		return false
	}
	got := make([]byte, len(text))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(conn, got)
		done <- err
	}()
	select {
	case err := <-done:
		return err == nil && string(got) == text
	case <-time.After(2 * time.Second):
		return false
	}
}

func TestNetworkChangedDropsOldConnections(t *testing.T) {
	startDirect(t)
	web, dns := echo(t, "tcp"), echo(t, "udp")
	old, datagrams := openThrough(t, web), openThrough(t, dns)
	if !echoes(old, "hello") || !echoes(datagrams, "hello") {
		t.Fatal("no answer through the core")
	}

	ended := make(chan struct{})
	go func() {
		old.Read(make([]byte, 1))
		close(ended)
	}()
	select {
	case <-ended:
		t.Fatal("the connection ended by itself")
	case <-time.After(100 * time.Millisecond):
	}
	NetworkChanged()
	NetworkChanged()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the connection of the old network is still open")
	}

	if !roundTrip(t, web, "again") {
		t.Fatal("no new connection after the change")
	}
	if !echoes(datagrams, "again") {
		t.Fatal("UDP did not survive the change")
	}
	// macOS refuses to end a UDP socket that is not connected, Android does not. So look at the list too.
	NetworkChanged()
	if !roundTrip(t, dns, "again") {
		t.Fatal("no new UDP after the change")
	}
	dialed.mu.Lock()
	remembered := len(dialed.conns)
	dialed.mu.Unlock()
	if remembered != 0 {
		t.Fatal("a UDP socket is on the list of connections to end")
	}
	if !Stats().Running {
		t.Fatal("the core has stopped")
	}
}

// The server has fallen silent in the middle of an upload. The core's own Close leaves such a connection open.
func TestStopEndsAStuckUpload(t *testing.T) {
	startDirect(t) // the first run starts goroutines that live as long as the process
	Stop()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	server := serve(t, func(net.Conn) { <-release }) // reads nothing
	before := settledGoroutines()

	startDirect(t)
	conn := openThrough(t, server.Destination)
	var sent atomic.Int64
	go func() {
		data := make([]byte, 64<<10)
		for {
			n, err := conn.Write(data)
			if err != nil {
				return
			}
			sent.Add(int64(n))
		}
	}()
	for last, end := int64(-1), time.Now().Add(20*time.Second); sent.Load() == 0 || sent.Load() != last; {
		if time.Now().After(end) {
			t.Fatal("the upload does not get stuck")
		}
		last = sent.Load()
		time.Sleep(500 * time.Millisecond)
	}
	dialed.mu.Lock()
	sockets := slices.Clone(dialed.conns)
	dialed.mu.Unlock()
	if len(sockets) != 1 {
		t.Fatalf("the core has dialed %d sockets, want 1", len(sockets))
	}

	begin := time.Now()
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(begin); took > time.Second {
		t.Fatalf("Stop took %v", took)
	}
	closed := func() bool { return sockets[0].Control(func(uintptr) {}) != nil }
	// One more than before: the server's own, it still holds its side.
	for end := time.Now().Add(5 * time.Second); !closed() || runtime.NumGoroutine() > before+1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("5 s after Stop: socket closed = %v, goroutines %d, before the start %d",
				closed(), runtime.NumGoroutine(), before)
		}
	}
}

func TestNetworkChangedIsSafeAtAnyTime(t *testing.T) {
	Stop()
	NetworkChanged() // no core

	web := echo(t, "tcp")
	stop := make(chan struct{})
	var caller sync.WaitGroup
	caller.Add(1)
	go func() {
		defer caller.Done()
		for {
			select {
			case <-stop:
				return
			default:
				NetworkChanged()
				time.Sleep(time.Millisecond)
			}
		}
	}()
	for i := 0; i < 10; i++ {
		startDirect(t)
		roundTrip(t, web, "hello") // may fail, its connection can be dropped
		if err := Stop(); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	caller.Wait()

	startDirect(t)
	if !roundTrip(t, web, "hello") {
		t.Fatal("no answer after the changes")
	}
	// Start holds mu for its whole time. This call comes on the thread that reports the network.
	mu.Lock()
	done := make(chan struct{})
	go func() {
		NetworkChanged()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("NetworkChanged waits for Start")
	}
	mu.Unlock()
}

func TestSocketListDropsClosedOnes(t *testing.T) {
	var list socketList
	dialer := net.Dialer{Control: func(_, _ string, conn syscall.RawConn) error {
		list.add(conn)
		return nil
	}}
	address := echo(t, "tcp").NetAddr()
	open, err := dialer.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	for i := 0; i < 5*minPrune; i++ {
		conn, err := dialer.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	if len(list.conns) > minPrune {
		t.Fatalf("the list holds %d sockets, one is open", len(list.conns))
	}
	if !echoes(open, "hello") {
		t.Fatal("the search has hurt an open connection")
	}
	list.endAll()
	if echoes(open, "hello") {
		t.Fatal("the open connection had left the list")
	}
}
