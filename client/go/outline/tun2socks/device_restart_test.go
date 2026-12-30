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

package tun2socks

import (
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"localhost/client/go/outline"
	"localhost/client/go/outline/configregistry"
	perrs "localhost/client/go/outline/platerrors"
)

func newTestClient(t *testing.T) *outline.Client {
	t.Helper()
	server := refusingResolvers{udp: true}
	result := (&outline.ClientConfig{TransportParser: configregistry.NewDefaultTransportProvider(server, nil, server)}).
		New("", "transport: {$type: tcpudp, tcp: {$type: direct}, udp: {$type: direct}}")
	require.Nil(t, result.Error)
	return result.Client
}

// requireCarries sends one packet of an app through the device and wants the reply of the server back out of it. Every call
// needs a port of its own: the end of a connection of a device before also forgets a new one from the same port.
func requireCarries(t *testing.T, d *RemoteDevice, port uint16) {
	t.Helper()
	datagram := dns(port, 443, 0x01, 40)
	replies := make(chan []byte, 1)
	go func() { // ends with the reply or with the device
		defer close(replies)
		for buf := make([]byte, 1500); ; {
			n, err := d.rd.Read(buf)
			if err != nil {
				return
			}
			if _, header, content := split(buf[:n]); header != nil && binary.BigEndian.Uint16(header[2:]) == port {
				replies <- content
				return
			}
		}
	}()
	_, err := d.Write(fromPhone(protocolUDP, [4]byte{192, 0, 2, 1}, datagram))
	require.NoError(t, err)
	select {
	case reply := <-replies:
		require.Equal(t, refusingResolvers{}.reply("192.0.2.1:443", datagram[8:]), reply)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the device carries nothing")
	}
}

// What the app does when it builds the device again on a new TUN: old.Close, then the new device. The next start of the
// user may come in between, and then the restart is the late one.
func TestRestartRemoteDevice(t *testing.T) {
	first := ConnectRemoteDevice(newTestClient(t))
	require.Nil(t, first.Error)

	second := RestartRemoteDevice(first.Device, newTestClient(t))
	require.Nil(t, second.Error)
	require.Equal(t, errRemoteDeviceClosed(), first.Device.CheckServer(0), "the restart closes the old device")
	requireCarries(t, second.Device, 42000)

	require.Nil(t, second.Device.Close())
	next := ConnectRemoteDevice(newTestClient(t))
	require.Nil(t, next.Error)
	defer next.Device.Close()

	client := newTestClient(t)
	late := RestartRemoteDevice(second.Device, client)
	require.Nil(t, late.Device)
	require.Equal(t, perrs.OperationCanceled, late.Error.Code)
	requireCarries(t, next.Device, 42001)

	// The session of the refused client has ended.
	conn, err := client.DialStream(t.Context(), "169.254.113.53:53")
	require.NoError(t, err)
	begin := time.Now()
	_, err = conn.Read(make([]byte, 1))
	require.Equal(t, io.EOF, err)
	require.Less(t, time.Since(begin), 5*time.Second)
}

func TestRestartRemoteDeviceWithoutAnOldOne(t *testing.T) {
	for _, old := range []*RemoteDevice{nil, {}} {
		result := RestartRemoteDevice(old, newTestClient(t))
		require.Nil(t, result.Device)
		require.Equal(t, perrs.InternalError, result.Error.Code)
	}
}
