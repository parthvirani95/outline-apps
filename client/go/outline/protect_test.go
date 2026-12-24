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
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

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

// Every kind of socket that a direct connection opens bypasses the VPN: TCP, connected UDP, and the UDP listener that
// serves many destinations.
func TestDirectUDPDialerIsProtected(t *testing.T) {
	peer, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer peer.Close()
	web, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer web.Close()
	protector := &recordingProtector{}
	SetSocketProtector(protector)
	t.Cleanup(func() { SetSocketProtector(nil) })
	tcpDialer, udpDialer, udpListener := newDirectDialers()

	stream, err := tcpDialer.DialStream(context.Background(), web.Addr().String())
	require.NoError(t, err)
	defer stream.Close()
	require.Len(t, protector.fds, 1, "TCP")

	connected, err := udpDialer.DialPacket(context.Background(), peer.LocalAddr().String())
	require.NoError(t, err)
	defer connected.Close()
	_, err = connected.Write([]byte("one"))
	require.NoError(t, err)
	require.Len(t, protector.fds, 2, "connected UDP")

	listening, err := udpListener.ListenPacket(context.Background())
	require.NoError(t, err)
	defer listening.Close()
	to := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(peer.LocalAddr().String()))
	_, err = listening.WriteTo([]byte("two"), to)
	require.NoError(t, err)
	require.Len(t, protector.fds, 3, "UDP listener")

	for _, fd := range protector.fds {
		require.Positive(t, fd)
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
