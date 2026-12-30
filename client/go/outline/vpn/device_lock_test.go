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

package vpn

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/network"
	"golang.getoutline.org/sdk/network/packetrelay"
	"golang.getoutline.org/sdk/transport"

	perrs "localhost/client/go/outline/platerrors"
)

// The Close of an old device beside the start of the next one. Both use the one lwIP stack of the process, see stackMu.

var refusing = transport.FuncStreamDialer(func(context.Context, string) (transport.StreamConn, error) {
	return nil, errors.New("refused")
})

func connectDevice(t *testing.T, pr packetrelay.PacketRelay) *RemoteDevice {
	t.Helper()
	dev, err := ConnectRemoteDevice(context.Background(), refusing, pr)
	require.NoError(t, err)
	t.Cleanup(func() { dev.Close() })
	return dev
}

// sdkModel does what lwip2transport (v0.1.1) and the stack behind it do with the one stack of the process, step by step in
// the same order. With it a test can stop a Close in one of its two gaps, which nobody can hit in the real one.
type sdkModel struct {
	instMu sync.Mutex // instMu of the SDK
	inst   *modelDevice

	mu     sync.Mutex
	conns  map[string]bool // tcpConns and udpConns: of the process, not of a device
	panics int
}

type modelDevice struct {
	model               *sdkModel
	done                chan struct{}
	afterLook, afterEnd *gap
}

// gap is a place where the first who comes by stands until the test lets it go on.
type gap struct {
	taken         atomic.Bool
	reached, goOn chan struct{}
}

func newGap() *gap { return &gap{reached: make(chan struct{}), goOn: make(chan struct{})} }

func (g *gap) stand() {
	if g != nil && g.taken.CompareAndSwap(false, true) {
		close(g.reached)
		<-g.goOn
	}
}

func (m *sdkModel) configure(transport.StreamDialer, packetrelay.PacketRelay) (network.IPDevice, error) {
	m.instMu.Lock()
	defer m.instMu.Unlock()
	if m.inst != nil {
		m.inst.Close()
	}
	m.inst = &modelDevice{model: m, done: make(chan struct{})}
	return m.inst, nil
}

func (m *sdkModel) open(conn string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.conns[conn] = true
}

func (d *modelDevice) Close() error {
	select {
	case <-d.done:
		return nil
	default:
	}
	d.afterLook.stand()
	d.closeDone()
	d.afterEnd.stand()
	d.model.mu.Lock()
	defer d.model.mu.Unlock()
	clear(d.model.conns)
	return nil
}

func (d *modelDevice) closeDone() {
	defer func() {
		if recover() != nil { // "close of closed channel": in the app the process dies here
			d.model.mu.Lock()
			defer d.model.mu.Unlock()
			d.model.panics++
		}
	}()
	close(d.done)
}

func (d *modelDevice) isOpen() bool {
	select {
	case <-d.done:
		return false
	default:
		return true
	}
}

func (d *modelDevice) MTU() int                    { return 1500 }
func (d *modelDevice) Read([]byte) (int, error)    { <-d.done; return 0, io.EOF }
func (d *modelDevice) Write(p []byte) (int, error) { return len(p), nil }

// The old device stands in the middle of its Close when the next start comes. Without stackMu the start goes ahead, and
//   - in the first gap both close the channel of the old device, and the process dies;
//   - in both the end of the old Close cuts the connections of the new device.
func TestALateCloseDoesNotMeetTheNextStart(t *testing.T) {
	for name, stopAt := range map[string]func(*modelDevice, *gap){
		"it has looked whether it is closed":   func(d *modelDevice, g *gap) { d.afterLook = g },
		"its connections are not yet cut down": func(d *modelDevice, g *gap) { d.afterEnd = g },
	} {
		t.Run(name, func(t *testing.T) {
			m := &sdkModel{conns: map[string]bool{}}
			before := configureDevice
			configureDevice = m.configure
			t.Cleanup(func() { configureDevice = before }) // runs behind the Close of connectDevice

			old := connectDevice(t, noRelay{})
			g := newGap()
			stopAt(m.inst, g)
			var both sync.WaitGroup
			both.Go(func() { old.Close() })
			<-g.reached

			started := make(chan struct{})
			both.Go(func() {
				defer close(started)
				next, err := ConnectRemoteDevice(context.Background(), refusing, noRelay{})
				if err != nil {
					t.Error(err)
					return
				}
				t.Cleanup(func() { next.Close() })
				m.open("of the next device")
			})
			select {
			case <-started:
				t.Error("the next start did not wait for the Close that runs")
			case <-time.After(300 * time.Millisecond):
			}
			close(g.goOn)
			both.Wait()

			require.Zero(t, m.panics, "the channel of the old device was closed twice")
			require.True(t, m.conns["of the next device"], "the late Close cut a connection of the next device")
			require.True(t, m.inst.isOpen(), "the next device is closed")
		})
	}
}

// fromApp is a UDP packet of an app.
func fromApp(port uint16) []byte {
	p := make([]byte, 20+8+4)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8], p[9] = 64, 17
	copy(p[12:], []byte{10, 0, 0, 2, 192, 0, 2, 1})
	binary.BigEndian.PutUint16(p[20:], port)
	binary.BigEndian.PutUint16(p[22:], 443)
	binary.BigEndian.PutUint16(p[24:], 12)
	return p
}

// A restart of the old device that comes behind the next start, on the real stack.
func TestALateRestartLeavesTheNewDeviceAlone(t *testing.T) {
	old := connectDevice(t, noRelay{})
	require.NoError(t, old.Close())
	next := connectDevice(t, noRelay{})

	late, err := RestartRemoteDevice(context.Background(), old, refusing, noRelay{})
	require.Nil(t, late)
	require.Equal(t, perrs.OperationCanceled, perrs.ToPlatformError(err).Code, "no failed server: the app counts those")
	_, err = next.Write(fromApp(40000))
	require.NoError(t, err, "the late restart closed the new device")

	// Nor does a second end of the old one do anything.
	require.NoError(t, old.Close())
	_, err = next.Write(fromApp(40000))
	require.NoError(t, err)
}

func TestRestartTakesThePlaceOfTheLastDevice(t *testing.T) {
	dev := connectDevice(t, noRelay{})
	for _, closedBefore := range []bool{false, true, false} {
		if closedBefore {
			require.NoError(t, dev.Close())
		}
		again, err := RestartRemoteDevice(context.Background(), dev, refusing, noRelay{})
		require.NoError(t, err)
		t.Cleanup(func() { again.Close() })
		_, err = dev.Write(fromApp(40000))
		require.ErrorIs(t, err, network.ErrClosed)
		_, err = again.Write(fromApp(40000))
		require.NoError(t, err)
		dev = again
	}
	_, err := RestartRemoteDevice(context.Background(), nil, refusing, noRelay{})
	require.Error(t, err)
}

// countingRelay counts the UDP connections of the stack and their packets.
type countingRelay struct {
	associations, packets atomic.Int32
	end                   chan struct{}
}

type countingAssociation struct{ *countingRelay }

func (r *countingRelay) NewAssociation() (packetrelay.PacketSender, packetrelay.PacketReceiver, error) {
	r.associations.Add(1)
	return countingAssociation{r}, countingAssociation{r}, nil
}

func (a countingAssociation) SendPacket([]byte, netip.AddrPort) error {
	a.packets.Add(1)
	return nil
}

func (a countingAssociation) Close() error { return nil }

func (a countingAssociation) ReceivePackets(packetrelay.PacketHandler) error {
	<-a.end
	return nil
}

// The real stack: the Close of an old device, its restart and the next start, all at once. The next device always carries
// in the end, over the connection that it had from the beginning. Without stackMu this is red only by luck, unlike the
// tests above; what it shows for sure is that nothing hangs.
func TestTheNextDeviceCarriesWhateverTheOldOneDoes(t *testing.T) {
	before := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(before) })

	for round := range 100 {
		// A port of its own: the end of a UDP connection of the round before also forgets a new one from the same port.
		packet := fromApp(uint16(41000 + round))
		old, err := ConnectRemoteDevice(context.Background(), refusing, noRelay{})
		require.NoError(t, err)
		relay := &countingRelay{end: make(chan struct{})}
		var next, restarted *RemoteDevice
		var nextErr, firstErr, restartErr error
		var all sync.WaitGroup
		all.Go(func() { old.Close() })
		all.Go(func() { restarted, restartErr = RestartRemoteDevice(context.Background(), old, refusing, noRelay{}) })
		all.Go(func() {
			if next, nextErr = ConnectRemoteDevice(context.Background(), refusing, relay); nextErr == nil {
				_, firstErr = next.Write(packet)
			}
		})
		finished := make(chan struct{})
		go func() {
			all.Wait()
			close(finished)
		}()
		select {
		case <-finished:
		case <-time.After(10 * time.Second):
			t.Fatal("a close or a start hangs")
		}
		require.NoError(t, nextErr)
		require.NoError(t, firstErr)
		if restartErr != nil {
			require.Equal(t, perrs.OperationCanceled, perrs.ToPlatformError(restartErr).Code)
		} else {
			_, err = restarted.Write(packet)
			require.ErrorIs(t, err, network.ErrClosed, "the next start takes the place of the restarted one")
		}

		_, err = next.Write(packet)
		require.NoError(t, err)
		require.Eventually(t, func() bool { return relay.packets.Load() == 2 }, 5*time.Second, time.Millisecond)
		require.EqualValues(t, 1, relay.associations.Load(), "the connection of the next device was cut")
		require.NoError(t, next.Close())
		if restarted != nil {
			require.NoError(t, restarted.Close())
		}
		close(relay.end)
	}
}
