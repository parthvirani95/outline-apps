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
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/platform"
	"golang.org/x/sys/unix"
)

const tunConfig = `{
	"log": {"access": "none", "error": "none", "loglevel": "none"},
	"inbounds": [{"tag": "tun-in", "protocol": "tun", "settings": {"name": "xray0", "MTU": 1500}}EXTRA],
	"outbounds": [{"tag": "proxy", "protocol": "blackhole"}]
}`

var tunnelConfig = strings.Replace(tunConfig, "EXTRA", "", 1)

// tunnel stands in for the tunnel of the VPN service: Start gets own, the system's side is peer.
type tunnel struct{ own, peer int }

func newTunnel(t *testing.T) tunnel {
	t.Helper()
	if runtime.GOOS != "darwin" {
		t.Skip("the core for Linux takes only a real tun device")
	}
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range fds {
		unix.CloseOnExec(fd)
		if err := unix.SetNonblock(fd, true); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
	}
	return tunnel{own: fds[0], peer: fds[1]}
}

// ping is an echo request with the 4 bytes that macOS and iOS put in front of a packet. The core's own
// network stack answers it, so nothing is dialed.
func ping(seq uint16) []byte {
	p := make([]byte, 4+20+8)
	p[3] = unix.AF_INET
	ip := p[4:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	ip[8], ip[9] = 64, unix.IPPROTO_ICMP
	copy(ip[12:], net.IPv4(192, 0, 2, 10).To4())
	copy(ip[16:], net.IPv4(192, 0, 2, 20).To4())
	icmp := ip[20:]
	icmp[0] = 8
	binary.BigEndian.PutUint16(icmp[6:], seq)
	return p
}

// answers reports whether the core reads the tunnel and answers a ping through it.
func (tn tunnel) answers(seq uint16) bool {
	b := make([]byte, 2000)
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		unix.Write(tn.peer, ping(seq)) // may be refused while the queue is full, so again and again
		for {
			n, err := unix.Read(tn.peer, b)
			if err != nil {
				break
			}
			if n == 32 && b[24] == 0 && binary.BigEndian.Uint16(b[30:]) == seq {
				return true
			}
		}
	}
	return false
}

// drain empties the queue of fd.
func drain(fd int) {
	b := make([]byte, 2000)
	for {
		if _, err := unix.Read(fd, b); err != nil {
			return
		}
	}
}

// requireNoReader fails when somebody beside the test still takes packets from the tunnel.
func (tn tunnel) requireNoReader(t *testing.T) {
	t.Helper()
	drain(tn.own)
	b := make([]byte, 2000)
	for i := 0; i < 20; i++ {
		mark := fmt.Sprintf("mark %d", i)
		if _, err := unix.Write(tn.peer, []byte(mark)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Millisecond) // time for another reader to take it
		n, err := unix.Read(tn.own, b)
		if err != nil {
			t.Fatalf("packet %d is gone: %v", i, err)
		}
		if string(b[:n]) != mark {
			t.Fatalf("packet %d is another one", i)
		}
	}
}

func TestHandleReachesTheCoreWithOneEnvironmentValue(t *testing.T) {
	first := ""
	for i := 0; i < 2; i++ {
		tun := newTunnel(t)
		if err := Start(tunnelConfig, tun.own); err != nil {
			t.Fatal(err)
		}
		value := os.Getenv(platform.TunFdKey)
		read := tun.answers(uint16(i + 1))
		slot, err := strconv.Atoi(value)
		if err != nil {
			t.Fatalf("start %d: the environment holds %q", i, value)
		}
		var stat unix.Stat_t
		statErr := unix.Fstat(slot, &stat)
		if err := Stop(); err != nil {
			t.Fatal(err)
		}
		if !read {
			t.Fatalf("start %d: the core does not read this tunnel", i)
		}
		if statErr != nil || stat.Mode&unix.S_IFMT != unix.S_IFCHR {
			t.Fatalf("start %d: the number of the environment still stands for the tunnel", i)
		}
		if i == 0 {
			first = value
		} else if value != first {
			t.Fatalf("the environment changed from %s to %s", first, value)
		}
	}
}

func TestStartRefusesAHandleThatIsNotATunnel(t *testing.T) {
	tun := newTunnel(t)
	if err := Start(tunnelConfig, tun.own); err != nil { // so that our own numbers exist
		t.Fatal(err)
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	closed, err := unix.FcntlInt(uintptr(tun.own), unix.F_DUPFD_CLOEXEC, 200)
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(closed)
	requireRefused := func(name string, fd int) {
		t.Helper()
		if Start(tunnelConfig, fd) == nil {
			Stop()
			t.Errorf("%s: accepted", name)
		}
		if Stats().Running {
			t.Errorf("%s: running", name)
		}
	}
	requireRefused("closed", closed)
	requireRefused("our number", tunnelSlot)
	requireRefused("our /dev/null", emptySlot)

	// As in the very first start: our own files take the lowest free numbers.
	oldSlot, oldEmpty := tunnelSlot, emptySlot
	lowest, err := unix.Dup(tun.own)
	if err != nil {
		t.Fatal(err)
	}
	unix.Close(lowest)
	tunnelSlot, emptySlot = -1, -1
	requireRefused("closed before the first start", lowest)
	unix.Close(oldSlot)
	unix.Close(oldEmpty)
}

// Contract B4: a new session on the same tunnel must not lose packets to the old one.
func TestStopLeavesNoReaderOnTheHandle(t *testing.T) {
	tun := newTunnel(t)
	for round := 0; round < 20; round++ {
		if err := Start(tunnelConfig, tun.own); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if !tun.answers(uint16(round + 1)) {
			t.Fatalf("round %d: the core does not read the tunnel", round)
		}
		stop := make(chan struct{})
		var writer sync.WaitGroup
		writer.Add(1)
		go func() {
			defer writer.Done()
			for {
				select {
				case <-stop:
					return
				default:
					unix.Write(tun.peer, ping(0))
				}
			}
		}()
		time.Sleep(5 * time.Millisecond)
		err := Stop()
		close(stop)
		writer.Wait()
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		tun.requireNoReader(t)
		drain(tun.peer)
	}
}

// The tun has started when the second inbound finds its port taken.
func TestFailedStartLeavesNoReaderOnTheHandle(t *testing.T) {
	tun := newTunnel(t)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	config := strings.Replace(tunConfig, "EXTRA", fmt.Sprintf(
		`, {"tag": "taken", "protocol": "http", "listen": "127.0.0.1", "port": %d}`, taken.Addr().(*net.TCPAddr).Port), 1)
	for i := 0; i < 5; i++ {
		failed := Start(config, tun.own)
		if failed == nil {
			Stop()
			t.Fatal("started on a port that is taken")
		}
		if strings.Contains(failed.Error(), "127.0.0.1") {
			t.Fatal("the error holds an address")
		}
		tun.requireNoReader(t)
	}
	if err := Start(tunnelConfig, tun.own); err != nil {
		t.Fatal(err)
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
}

// stuck is a part of the core that does not end.
type stuck struct{ release chan struct{} }

func (*stuck) Type() interface{} { return (*stuck)(nil) }
func (*stuck) Start() error      { return nil }
func (s *stuck) Close() error    { <-s.release; return nil }

func TestStopHasATimeLimit(t *testing.T) {
	server, err := newInstance(directConfig)
	if err != nil {
		t.Fatal(err)
	}
	part := &stuck{release: make(chan struct{})}
	release := sync.OnceFunc(func() { close(part.release) })
	t.Cleanup(release)
	if err := server.AddFeature(part); err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	instance = server
	probes.setCore(server)
	mu.Unlock()

	begin := time.Now()
	stopped := make(chan bool, 1)
	go func() { stopped <- Stop() == nil }()
	select {
	case ok := <-stopped:
		if ok {
			t.Fatal("Stop says that a stuck core has ended")
		}
	case <-time.After(closeLimit + 2*time.Second):
		t.Fatal("Stop waits for ever")
	}
	if took := time.Since(begin); took < closeLimit {
		t.Fatalf("Stop gave up after %v", took)
	}
	if Stats().Running {
		t.Fatal("running after Stop")
	}
	if Start(directConfig, 0) == nil {
		t.Fatal("a second core was started beside the stuck one")
	}

	release()
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	startDirect(t)
}
