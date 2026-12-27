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
	"sync/atomic"

	"localhost/client/go/outline"
	"localhost/client/go/outline/vpn"
)

// TrafficBytes is what one [RemoteDevice] has carried since it was connected: payload only, without the IP, TCP and
// UDP headers. The in-app network stack answers and acknowledges by itself, so whole packets would show received bytes
// even when the server is dead. For the same reason a DNS answer that the SDK makes on the phone is not in Rx.
type TrafficBytes struct {
	Rx int64 // from the server towards the apps
	Tx int64 // from the apps towards the server
}

// TrafficBytes returns the current numbers. It takes no lock, never returns nil, and keeps the last values after Close.
func (d *RemoteDevice) TrafficBytes() *TrafficBytes {
	if d.traffic == nil {
		return &TrafficBytes{}
	}
	return &TrafficBytes{Rx: d.traffic.rx.Load(), Tx: d.traffic.tx.Load()}
}

// newRemoteDevice is the only place that builds a [RemoteDevice] around a connected device, so the counter can never be
// forgotten.
func newRemoteDevice(rd *vpn.RemoteDevice, client *outline.Client) *RemoteDevice {
	traffic := &trafficCounter{}
	rd.ReadWriteCloser = &countingDevice{ReadWriteCloser: rd.ReadWriteCloser, traffic: traffic}
	return &RemoteDevice{rd: rd, client: client, traffic: traffic}
}

type trafficCounter struct {
	rx, tx atomic.Int64
}

// countingDevice counts the packets of a device. One call carries one packet, in both directions.
type countingDevice struct {
	io.ReadWriteCloser
	traffic *trafficCounter
}

var _ io.WriterTo = (*countingDevice)(nil)

func (d *countingDevice) Write(p []byte) (int, error) {
	n, err := d.ReadWriteCloser.Write(p)
	if err == nil {
		d.traffic.tx.Add(int64(payloadLen(p)))
	}
	return n, err
}

func (d *countingDevice) Read(p []byte) (int, error) {
	n, err := d.ReadWriteCloser.Read(p)
	if n > 0 {
		d.traffic.rx.Add(int64(receivedLen(p[:n])))
	}
	return n, err
}

// WriteTo keeps the way of [io.Copy]: the device writes its packets itself, without a buffer in between.
func (d *countingDevice) WriteTo(w io.Writer) (int64, error) {
	counted := &countingWriter{Writer: w, traffic: d.traffic}
	if src, ok := d.ReadWriteCloser.(io.WriterTo); ok {
		return src.WriteTo(counted)
	}
	// Without the WriteTo of this type, which would call itself.
	return io.Copy(counted, struct{ io.Reader }{d.ReadWriteCloser})
}

type countingWriter struct {
	io.Writer
	traffic *trafficCounter
}

func (w *countingWriter) Write(p []byte) (int, error) {
	n, err := w.Writer.Write(p)
	if err == nil {
		w.traffic.rx.Add(int64(receivedLen(p)))
	}
	return n, err
}

const (
	protocolTCP = 6
	protocolUDP = 17
)

const (
	portDNS         = 53
	dnsHeaderLen    = 12
	dnsFlagsByte    = 2
	dnsAnswerCutOff = 0x82 // QR and TC
)

// receivedLen is payloadLen for a packet towards the apps, but 0 for a DNS answer that says "cut off, ask over TCP".
// The dnstruncate relay of the SDK answers every question like that by itself when the server has no UDP: the bytes never
// left the phone, and they would hide a server that carries nothing. When a real server says it, nothing is lost: the
// answer over TCP counts.
func receivedLen(packet []byte) int {
	protocol, transport := transportOf(packet)
	if protocol == protocolUDP && len(transport) >= 8+dnsHeaderLen && binary.BigEndian.Uint16(transport) == portDNS &&
		transport[8+dnsFlagsByte]&dnsAnswerCutOff == dnsAnswerCutOff {
		return 0
	}
	return payloadLen(packet)
}

// payloadLen returns the bytes behind the IP and the TCP or UDP header of a packet; 0 for every other or broken packet.
// A later fragment has no TCP or UDP header and counts as 0 too.
func payloadLen(packet []byte) int {
	protocol, transport := transportOf(packet)
	switch protocol {
	case protocolTCP:
		if len(transport) < 20 {
			return 0
		}
		headerLen := int(transport[12]>>4) * 4
		if headerLen < 20 || headerLen > len(transport) {
			return 0
		}
		return len(transport) - headerLen
	case protocolUDP:
		if len(transport) < 8 {
			return 0
		}
		return len(transport) - 8
	default:
		return 0
	}
}

// transportOf returns what lies behind the IP header, and its protocol; nil for a broken packet and a later fragment.
func transportOf(packet []byte) (protocol byte, transport []byte) {
	if len(packet) == 0 {
		return 0, nil
	}
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return 0, nil
		}
		headerLen, total := int(packet[0]&0x0f)*4, int(binary.BigEndian.Uint16(packet[2:4]))
		fragmentOffset := binary.BigEndian.Uint16(packet[6:8]) & 0x1fff
		if headerLen < 20 || total < headerLen || total > len(packet) || fragmentOffset != 0 {
			return 0, nil
		}
		return packet[9], packet[headerLen:total]
	case 6:
		if len(packet) < 40 {
			return 0, nil
		}
		total := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
		if total > len(packet) {
			return 0, nil
		}
		return packet[6], packet[40:total]
	default:
		return 0, nil
	}
}
