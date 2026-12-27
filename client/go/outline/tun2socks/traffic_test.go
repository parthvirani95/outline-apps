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
	"errors"
	"io"
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/network/dnstruncate"

	"localhost/client/go/outline/vpn"
)

// ipv4 returns an IPv4 packet with a header of ihl words.
func ipv4(protocol byte, ihl int, transport []byte) []byte {
	p := make([]byte, ihl*4, ihl*4+len(transport))
	p[0] = 0x40 | byte(ihl)
	binary.BigEndian.PutUint16(p[2:], uint16(ihl*4+len(transport)))
	p[9] = protocol
	return append(p, transport...)
}

func ipv6(next byte, transport []byte) []byte {
	p := make([]byte, 40, 40+len(transport))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(transport)))
	p[6] = next
	return append(p, transport...)
}

// tcp returns a TCP segment with a header of offset words.
func tcp(offset, payload int) []byte {
	s := make([]byte, offset*4+payload)
	s[12] = byte(offset) << 4
	return s
}

func udp(payload int) []byte { return make([]byte, 8+payload) }

func TestTrafficBytesPayloadLen(t *testing.T) {
	fragment := ipv4(protocolUDP, 5, udp(100))
	binary.BigEndian.PutUint16(fragment[6:], 185) // not the first piece
	tooLong := ipv4(protocolUDP, 5, udp(100))
	binary.BigEndian.PutUint16(tooLong[2:], 1000)
	for name, tc := range map[string]struct {
		packet []byte
		want   int
	}{
		"tcp data":                 {ipv4(protocolTCP, 5, tcp(5, 1000)), 1000},
		"tcp with options":         {ipv4(protocolTCP, 5, tcp(8, 7)), 7},
		"ip with options":          {ipv4(protocolTCP, 7, tcp(5, 9)), 9},
		"a bare acknowledgement":   {ipv4(protocolTCP, 5, tcp(5, 0)), 0},
		"udp":                      {ipv4(protocolUDP, 5, udp(48)), 48},
		"padding is not counted":   {append(ipv4(protocolUDP, 5, udp(3)), 0, 0, 0, 0), 3},
		"ipv6 tcp":                 {ipv6(protocolTCP, tcp(5, 1200)), 1200},
		"ipv6 udp":                 {ipv6(protocolUDP, udp(5)), 5},
		"icmp":                     {ipv4(1, 5, make([]byte, 64)), 0},
		"later fragment":           {fragment, 0},
		"length beyond the packet": {tooLong, 0},
		"tcp offset beyond":        {ipv4(protocolTCP, 5, append(make([]byte, 12), 0xf0, 0, 0, 0, 0, 0, 0, 0)), 0},
		"cut ip header":            {[]byte{0x45, 0, 0}, 0},
		"cut ipv6 header":          {[]byte{0x60, 0, 0}, 0},
		"cut udp header":           {ipv4(protocolUDP, 5, make([]byte, 4)), 0},
		"other version":            {[]byte{0x10, 1, 2, 3}, 0},
		"empty":                    {nil, 0},
	} {
		require.Equal(t, tc.want, payloadLen(tc.packet), name)
	}
}

// dns returns a UDP datagram with a DNS message of size bytes and these flags in its third byte.
func dns(from, to uint16, flags byte, size int) []byte {
	d := udp(size)
	binary.BigEndian.PutUint16(d[0:], from)
	binary.BigEndian.PutUint16(d[2:], to)
	if size > 2 {
		d[8+2] = flags
	}
	return d
}

func TestTrafficBytesReceivedLen(t *testing.T) {
	const cutOff, plain = 0x83, 0x81 // QR and RD, with and without TC
	for name, tc := range map[string]struct {
		packet []byte
		want   int
	}{
		"cut off":                    {ipv4(protocolUDP, 5, dns(53, 40000, cutOff, 58)), 0},
		"cut off, ip with options":   {ipv4(protocolUDP, 7, dns(53, 40000, cutOff, 58)), 0},
		"cut off, ipv6":              {ipv6(protocolUDP, dns(53, 40000, cutOff, 58)), 0},
		"cut off, only a header":     {ipv4(protocolUDP, 5, dns(53, 40000, 0x82, 12)), 0},
		"a whole answer":             {ipv4(protocolUDP, 5, dns(53, 40000, plain, 58)), 58},
		"a question with the TC bit": {ipv4(protocolUDP, 5, dns(53, 40000, 0x02, 58)), 58},
		"from another port":          {ipv4(protocolUDP, 5, dns(443, 53, cutOff, 58)), 58},
		"no whole header":            {ipv4(protocolUDP, 5, dns(53, 40000, cutOff, 11)), 11},
		"tcp from port 53":           {ipv4(protocolTCP, 5, append([]byte{0, 53}, tcp(5, 90)[2:]...)), 90},
		"broken":                     {[]byte{0x45, 0, 0}, 0},
		"empty":                      {nil, 0},
	} {
		require.Equal(t, tc.want, receivedLen(tc.packet), name)
	}
}

type packetHandler func(p []byte, source netip.AddrPort) error

func (h packetHandler) HandlePacket(p []byte, source netip.AddrPort) error { return h(p, source) }

// The answers of the real relay, so that another mark in a newer SDK is seen here.
func TestTrafficBytesAnAnswerMadeOnThePhoneIsNotReceived(t *testing.T) {
	relay, err := dnstruncate.NewPacketRelay()
	require.NoError(t, err)
	sender, receiver, err := relay.NewAssociation()
	require.NoError(t, err)
	question := make([]byte, 40)
	question[2], question[5] = 0x01, 1 // RD, one question
	server := netip.MustParseAddrPort("192.0.2.1:53")
	require.NoError(t, sender.SendPacket(question, server))
	require.NoError(t, sender.Close())
	answers := 0
	require.NoError(t, receiver.ReceivePackets(packetHandler(func(answer []byte, from netip.AddrPort) error {
		answers++
		packet := ipv4(protocolUDP, 5, append(dns(from.Port(), 40000, 0, 0), answer...))
		require.Equal(t, 0, receivedLen(packet))
		require.Equal(t, len(question), payloadLen(packet), "it is one, and it has a length")
		return nil
	})))
	require.Equal(t, 1, answers)
}

// Every way a packet takes to the apps: Read, the WriteTo of the device, and io.Copy without one. A question counts as sent.
func TestTrafficBytesAnswersMadeOnThePhoneEveryWay(t *testing.T) {
	packets := func() [][]byte {
		return [][]byte{ipv4(protocolUDP, 5, dns(53, 40000, 0x83, 58)), ipv4(protocolTCP, 5, tcp(5, 1000))}
	}
	for name, read := range map[string]func(*RemoteDevice) error{
		"read": func(d *RemoteDevice) error {
			for buf := make([]byte, 1500); ; {
				if _, err := d.rd.Read(buf); err != nil {
					return nil
				}
			}
		},
		"write to": func(d *RemoteDevice) error {
			_, err := d.rd.ReadWriteCloser.(io.WriterTo).WriteTo(io.Discard)
			return err
		},
	} {
		for _, inner := range []io.ReadWriteCloser{&packetDevice{packets: packets()}, readerOnly{&packetDevice{packets: packets()}}} {
			d := deviceWith(inner)
			require.NoError(t, read(d), name)
			_, err := d.rd.Write(ipv4(protocolUDP, 5, dns(40000, 53, 0x01, 40)))
			require.NoError(t, err)
			require.Equal(t, TrafficBytes{Rx: 1000, Tx: 40}, *d.TrafficBytes(), name)
		}
	}
}

// packetDevice gives its packets one by one, by Read or by WriteTo, and takes everything.
type packetDevice struct {
	mu       sync.Mutex
	packets  [][]byte
	written  int
	writeTos int
	writeErr error
}

func (d *packetDevice) next() []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.packets) == 0 {
		return nil
	}
	p := d.packets[0]
	d.packets = d.packets[1:]
	return p
}

func (d *packetDevice) Read(p []byte) (int, error) {
	packet := d.next()
	if packet == nil {
		return 0, io.EOF
	}
	return copy(p, packet), nil
}

func (d *packetDevice) WriteTo(w io.Writer) (total int64, err error) {
	d.mu.Lock()
	d.writeTos++
	d.mu.Unlock()
	for packet := d.next(); packet != nil; packet = d.next() {
		n, err := w.Write(packet)
		total += int64(n)
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (d *packetDevice) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.writeErr != nil {
		return 0, d.writeErr
	}
	d.written++
	return len(p), nil
}

func (d *packetDevice) Close() error { return nil }

type readerOnly struct{ io.ReadWriteCloser }

func deviceWith(inner io.ReadWriteCloser) *RemoteDevice {
	return newRemoteDevice(&vpn.RemoteDevice{ReadWriteCloser: inner}, nil)
}

func TestTrafficBytesCountBothWays(t *testing.T) {
	inner := &packetDevice{packets: [][]byte{ipv4(protocolTCP, 5, tcp(5, 500)), ipv4(protocolTCP, 5, tcp(5, 0))}}
	d := deviceWith(inner)
	require.Equal(t, &TrafficBytes{}, d.TrafficBytes())

	// iPhone: out through RemoteDevice.Write.
	_, err := d.Write(ipv4(protocolUDP, 5, udp(40)))
	require.NoError(t, err)
	require.Equal(t, &TrafficBytes{Tx: 40}, d.TrafficBytes())

	// Both platforms: in through io.Copy, which must use the WriteTo of the device itself.
	n, err := io.Copy(io.Discard, d.rd.ReadWriteCloser)
	require.NoError(t, err)
	require.EqualValues(t, 540+40, n, "whole packets go on")
	require.Equal(t, 1, inner.writeTos)
	require.Equal(t, &TrafficBytes{Rx: 500, Tx: 40}, d.TrafficBytes())

	// Android: out through the embedded device.
	_, err = d.rd.ReadWriteCloser.Write(ipv4(protocolTCP, 5, tcp(5, 60)))
	require.NoError(t, err)
	require.Equal(t, &TrafficBytes{Rx: 500, Tx: 100}, d.TrafficBytes())
}

func TestTrafficBytesWithoutWriteTo(t *testing.T) {
	d := deviceWith(readerOnly{&packetDevice{packets: [][]byte{ipv4(protocolUDP, 5, udp(11))}}})
	_, err := io.Copy(io.Discard, d.rd.ReadWriteCloser)
	require.NoError(t, err)
	require.Equal(t, &TrafficBytes{Rx: 11}, d.TrafficBytes())
}

func TestTrafficBytesFailedWritesDoNotCount(t *testing.T) {
	d := deviceWith(&packetDevice{writeErr: errors.New("closed")})
	_, err := d.Write(ipv4(protocolUDP, 5, udp(40)))
	require.Error(t, err)
	require.Equal(t, &TrafficBytes{}, d.TrafficBytes())
}

func TestTrafficBytesStayAfterCloseAndNeverNil(t *testing.T) {
	d := deviceWith(&packetDevice{})
	_, err := d.Write(ipv4(protocolUDP, 5, udp(40)))
	require.NoError(t, err)
	require.Nil(t, d.Close())
	require.Equal(t, &TrafficBytes{Tx: 40}, d.TrafficBytes())
	require.Equal(t, &TrafficBytes{}, (&RemoteDevice{}).TrafficBytes())
}

func TestTrafficBytesWhileRunning(t *testing.T) {
	d := deviceWith(&packetDevice{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 500 {
				_, _ = d.Write(ipv4(protocolUDP, 5, udp(2)))
				_ = d.TrafficBytes()
			}
		})
	}
	wg.Wait()
	require.Equal(t, &TrafficBytes{Tx: 4000}, d.TrafficBytes())
}
