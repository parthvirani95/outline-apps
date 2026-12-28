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
//
// RxNames and TxNames are the part of Rx and Tx that is name lookups: UDP or TCP with port 53 on the server's side. An
// empty server can still answer names, so Rx alone does not show that it carries anything. Names over HTTPS (443) or
// private DNS (853) are not in them: they are real connections through this server.
type TrafficBytes struct {
	Rx int64 // from the server towards the apps
	Tx int64 // from the apps towards the server

	RxNames int64 // the name lookups in Rx
	TxNames int64 // the name lookups in Tx
}

// TrafficBytes returns the current numbers. It takes no lock, never returns nil, and keeps the last values after Close.
func (d *RemoteDevice) TrafficBytes() *TrafficBytes {
	if d.traffic == nil {
		return &TrafficBytes{}
	}
	// The names first: add counts them last, so they are never more than the whole.
	b := &TrafficBytes{RxNames: d.traffic.rxNames.Load(), TxNames: d.traffic.txNames.Load()}
	b.Rx, b.Tx = d.traffic.rx.Load(), d.traffic.tx.Load()
	return b
}

// newRemoteDevice is the only place that builds a [RemoteDevice] around a connected device, so the counter can never be
// forgotten.
func newRemoteDevice(rd *vpn.RemoteDevice, client *outline.Client) *RemoteDevice {
	traffic := &trafficCounter{}
	rd.ReadWriteCloser = &countingDevice{ReadWriteCloser: rd.ReadWriteCloser, traffic: traffic}
	return &RemoteDevice{rd: rd, client: client, traffic: traffic}
}

type trafficCounter struct {
	rx, tx, rxNames, txNames atomic.Int64
}

func (c *trafficCounter) addReceived(packet []byte) {
	all, names := received(packet)
	add(&c.rx, &c.rxNames, all, names)
}

func (c *trafficCounter) addSent(packet []byte) {
	all, names := sent(packet)
	add(&c.tx, &c.txNames, all, names)
}

func add(whole, part *atomic.Int64, all, names int) {
	whole.Add(int64(all))
	if names > 0 {
		part.Add(int64(names))
	}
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
		d.traffic.addSent(p)
	}
	return n, err
}

func (d *countingDevice) Read(p []byte) (int, error) {
	n, err := d.ReadWriteCloser.Read(p)
	if n > 0 {
		d.traffic.addReceived(p[:n])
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
		w.traffic.addReceived(p)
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

// received returns the content bytes of a packet towards the apps, and how many of them are a name lookup. A DNS answer
// that says "cut off, ask over TCP" is 0 in both: the dnstruncate relay of the SDK answers every question like that by
// itself when the server has no UDP. The bytes never left the phone, and they would hide a server that carries nothing.
// When a real server says it, nothing is lost: the answer over TCP counts.
func received(packet []byte) (all, names int) {
	protocol, header, content := split(packet)
	if len(content) == 0 || binary.BigEndian.Uint16(header) != portDNS {
		return len(content), 0
	}
	if protocol == protocolUDP && len(content) >= dnsHeaderLen && content[dnsFlagsByte]&dnsAnswerCutOff == dnsAnswerCutOff {
		return 0, 0
	}
	return len(content), len(content)
}

// sent is the same for a packet from the apps; there the port of the server's side is the destination.
func sent(packet []byte) (all, names int) {
	_, header, content := split(packet)
	if len(content) == 0 || binary.BigEndian.Uint16(header[2:]) != portDNS {
		return len(content), 0
	}
	return len(content), len(content)
}

// split returns the TCP or UDP header of a packet and the content behind it; nil for every other or broken packet, and
// for a later fragment, which has no such header.
func split(packet []byte) (protocol byte, header, content []byte) {
	protocol, transport := transportOf(packet)
	headerLen := 0
	switch protocol {
	case protocolTCP:
		if len(transport) < 20 {
			return 0, nil, nil
		}
		if headerLen = int(transport[12]>>4) * 4; headerLen < 20 {
			return 0, nil, nil
		}
	case protocolUDP:
		headerLen = 8
	default:
		return 0, nil, nil
	}
	if headerLen > len(transport) {
		return 0, nil, nil
	}
	return protocol, transport[:headerLen], transport[headerLen:]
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
