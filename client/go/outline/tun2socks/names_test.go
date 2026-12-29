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
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/network/lwip2transport"
	"golang.getoutline.org/sdk/transport"

	"localhost/client/go/outline"
	"localhost/client/go/outline/configregistry"
	"localhost/client/go/outline/vpn"
)

// refusingResolvers is a server behind which the first resolver refuses every name of the user and the second answers.
type refusingResolvers struct {
	udp    bool
	silent bool // nobody answers a name of the user
}

const refusedCode = 5

func (refusingResolvers) reply(resolver string, question []byte) []byte {
	reply := bytes.Clone(question)
	reply[2] |= 0x80
	if strings.HasPrefix(resolver, "1.1.1.1") && !bytes.Contains(question, []byte("\x03com\x00")) {
		reply[3] = refusedCode
		return reply
	}
	return append(reply, make([]byte, 50)...)
}

type halfPipe struct{ net.Conn }

func (halfPipe) CloseRead() error  { return nil }
func (halfPipe) CloseWrite() error { return nil }

func (s refusingResolvers) DialStream(_ context.Context, address string) (transport.StreamConn, error) {
	here, there := net.Pipe()
	go func() {
		defer there.Close()
		var length [2]byte
		if _, err := io.ReadFull(there, length[:]); err != nil {
			return
		}
		question := make([]byte, binary.BigEndian.Uint16(length[:]))
		if _, err := io.ReadFull(there, question); err != nil {
			return
		}
		if s.silent && !bytes.Contains(question, []byte("\x03com\x00")) {
			io.Copy(io.Discard, there)
			return
		}
		reply := s.reply(address, question)
		there.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...))
	}()
	return halfPipe{here}, nil
}

func (s refusingResolvers) ListenPacket(context.Context) (net.PacketConn, error) {
	if !s.udp {
		return nil, errors.New("no UDP")
	}
	return &resolverSocket{s: s, in: make(chan resolverPacket, 8), closed: make(chan struct{})}, nil
}

type resolverPacket struct {
	from    net.Addr
	content []byte
}

type resolverSocket struct {
	net.PacketConn
	s      refusingResolvers
	in     chan resolverPacket
	closed chan struct{}
	once   sync.Once
}

func (c *resolverSocket) WriteTo(p []byte, to net.Addr) (int, error) {
	c.in <- resolverPacket{to, c.s.reply(to.String(), p)}
	return len(p), nil
}

func (c *resolverSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case packet := <-c.in:
		return copy(p, packet.content), packet.from, nil
	case <-time.After(5 * time.Second):
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *resolverSocket) SetDeadline(time.Time) error { return nil }
func (c *resolverSocket) Close() error                { c.once.Do(func() { close(c.closed) }); return nil }

// connected returns the real network stack with the real client in front of a server.
func connected(t *testing.T, server refusingResolvers) (*outline.Client, *RemoteDevice) {
	result := (&outline.ClientConfig{TransportParser: configregistry.NewDefaultTransportProvider(server, nil, server)}).
		New("", "transport: {$type: tcpudp, tcp: {$type: direct}, udp: {$type: direct}}")
	require.Nil(t, result.Error)
	require.NoError(t, result.Client.StartSession())
	stack, err := lwip2transport.ConfigureDeviceWithRelay(result.Client, result.Client)
	require.NoError(t, err)
	return result.Client, newRemoteDevice(&vpn.RemoteDevice{ReadWriteCloser: stack}, result.Client)
}

func readPackets(d *RemoteDevice, to chan<- []byte) {
	for buf := make([]byte, 1500); ; {
		n, err := d.rd.Read(buf)
		if err != nil {
			return
		}
		to <- bytes.Clone(buf[:n])
	}
}

var localDNS = [4]byte{169, 254, 113, 53}

func fromPhone(protocol byte, to [4]byte, content []byte) []byte {
	p := ipv4(protocol, 5, content)
	p[8] = 64
	copy(p[12:], []byte{10, 0, 0, 2})
	copy(p[16:], to[:])
	return p
}

const fin, syn, psh, ack = 0x01, 0x02, 0x08, 0x10

func tcpSegment(port uint16, flags byte, seq, acked uint32, content []byte) []byte {
	s := append(ports(port, portDNS, tcp(5, 0)), content...)
	binary.BigEndian.PutUint32(s[4:], seq)
	binary.BigEndian.PutUint32(s[8:], acked)
	s[13] = flags
	binary.BigEndian.PutUint16(s[14:], 65535)
	return s
}

// The real network stack with the real client: the phone gets the reply of the second resolver from the address that it
// has asked, and all of it, and nothing else, counts as names.
func TestTrafficBytesNamesThroughBothResolvers(t *testing.T) {
	name := append([]byte{0, 7, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x01a\x07example\x00\x00\x01\x00\x01"...)
	for way, server := range map[string]refusingResolvers{"udp": {udp: true}, "server without udp": {}} {
		t.Run(way, func(t *testing.T) {
			client, d := connected(t, server)
			fromStack := make(chan []byte, 1000)
			var wg sync.WaitGroup
			wg.Go(func() { readPackets(d, fromStack) })
			defer func() { // the end of the device has ended the names too
				conn, err := client.DialStream(t.Context(), "169.254.113.53:53")
				require.NoError(t, err)
				begin := time.Now()
				_, err = conn.Read(make([]byte, 1))
				require.Equal(t, io.EOF, err)
				require.Less(t, time.Since(begin), 5*time.Second)
			}()
			defer wg.Wait()
			defer d.Close()

			send := func(protocol byte, content []byte) {
				_, err := d.Write(fromPhone(protocol, localDNS, content))
				require.NoError(t, err)
			}
			// next returns the header and the content of the next packet for this port that has a content or one of the flags.
			next := func(port uint16, flags byte) (header, content []byte) {
				timeout := time.After(5 * time.Second)
				for {
					select {
					case p := <-fromStack:
						protocol, header, content := split(p)
						if header == nil || binary.BigEndian.Uint16(header[2:]) != port {
							continue
						}
						require.Equal(t, []byte{169, 254, 113, 53}, p[12:16])
						require.EqualValues(t, portDNS, binary.BigEndian.Uint16(header))
						if len(content) > 0 || protocol == protocolTCP && header[13]&flags != 0 {
							return header, content
						}
					case <-timeout:
						require.FailNow(t, "no answer of the stack")
					}
				}
			}
			askUDP := func(port uint16) []byte {
				send(protocolUDP, append(ports(port, portDNS, udp(0)), name...))
				_, reply := next(port, 0)
				return reply
			}
			want := server.reply("8.8.8.8:53", name)

			if server.udp {
				asked := int64(0)
				require.Eventually(t, func() bool { // until the start has found UDP, the answer is "ask over TCP"
					asked++
					reply := askUDP(uint16(40000 + asked))
					return bytes.Equal(want, reply)
				}, 5*time.Second, 10*time.Millisecond)
				sent := asked * int64(len(name))
				require.Equal(t, TrafficBytes{Rx: int64(len(want)), RxNames: int64(len(want)), Tx: sent, TxNames: sent}, *d.TrafficBytes())
				return
			}

			require.EqualValues(t, dnsAnswerCutOff, askUDP(40000)[dnsFlagsByte]&dnsAnswerCutOff)
			require.Zero(t, d.TrafficBytes().Rx, "made on the phone")

			segment := func(flags byte, seq, acked uint32, content []byte) {
				send(protocolTCP, tcpSegment(41000, flags, seq, acked, content))
			}
			segment(syn, 1000, 0, nil)
			shaken, _ := next(41000, syn)
			acked := binary.BigEndian.Uint32(shaken[4:]) + 1
			segment(ack, 1001, acked, nil)
			segment(ack|psh, 1001, acked, append([]byte{0, byte(len(name))}, name...))
			_, reply := next(41000, 0)
			require.Equal(t, append([]byte{0, byte(len(want))}, want...), reply)
			require.Equal(t, TrafficBytes{
				Rx: int64(len(want)) + 2, RxNames: int64(len(want)) + 2,
				Tx: int64(2*len(name)) + 2, TxNames: int64(2*len(name)) + 2,
			}, *d.TrafficBytes())
		})
	}
}

// However many questions one app has on one connection: the packets of the other apps go on, and what has been taken is
// answered. The stack holds one lock for all of them.
func TestManyNamesOnOneConnectionStopNothing(t *testing.T) {
	const theApp, otherApp = 41000, 50000
	question := func(id int) []byte {
		return append([]byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, "\x01a\x07example\x00\x00\x01\x00\x01"...)
	}
	for name, tc := range map[string]struct {
		questions, perSegment int
		silent                bool
		atLeast               int // answers
		ends                  bool
	}{
		"in one segment":          {45, 45, false, 45, false},
		"in many segments":        {200, 1, false, 200, false},
		"silent, in one segment":  {45, 45, true, 0, false},
		"silent, in many":         {200, 1, true, 0, false},
		"too many":                {1000, 20, false, 200, true},
		"too many, one a segment": {1000, 1, false, 200, true},
	} {
		t.Run(name, func(t *testing.T) {
			_, d := connected(t, refusingResolvers{udp: true, silent: tc.silent})
			fromStack, toStack := make(chan []byte, 5000), make(chan []byte, 5000)
			var wg sync.WaitGroup
			wg.Go(func() { readPackets(d, fromStack) })
			wg.Go(func() { // one packet after the other, like the tunnel of the phone
				for p := range toStack {
					d.Write(p)
				}
			})
			defer wg.Wait()
			defer close(toStack)
			defer d.Close()

			toStack <- fromPhone(protocolTCP, localDNS, tcpSegment(theApp, syn, 1000, 0, nil))
			var acked uint32
			var begin time.Time
			var stream []byte
			answered, ended, otherAnswered := map[uint16]bool{}, false, false
			timeout := time.After(20 * time.Second)
			for !otherAnswered || len(answered) < tc.atLeast || tc.ends && !ended {
				var p []byte
				select {
				case p = <-fromStack:
				case <-timeout:
					require.FailNow(t, "the tunnel stands still", "other app answered: %v, answers: %d, ended: %v", otherAnswered, len(answered), ended)
				}
				_, header, content := split(p)
				if header == nil {
					continue
				}
				if binary.BigEndian.Uint16(header[2:]) == otherApp {
					otherAnswered = true
					require.Less(t, time.Since(begin), 3*time.Second)
					continue
				}
				seq, flags := binary.BigEndian.Uint32(header[4:]), header[13]
				require.Zero(t, flags&0x04, "reset")
				if flags&syn != 0 {
					acked = seq + 1
					toStack <- fromPhone(protocolTCP, localDNS, tcpSegment(theApp, ack, 1001, acked, nil))
					time.Sleep(100 * time.Millisecond) // the stack refuses content until the connection stands
					begin = time.Now()
					next := uint32(1001)
					for id := 0; id < tc.questions; {
						var segment []byte
						for range tc.perSegment {
							segment = append(append(segment, 0, byte(len(question(id)))), question(id)...)
							id++
						}
						toStack <- fromPhone(protocolTCP, localDNS, tcpSegment(theApp, ack|psh, next, acked, segment))
						next += uint32(len(segment))
					}
					toStack <- fromPhone(protocolUDP, [4]byte{9, 9, 9, 9}, append(ports(otherApp, portDNS, udp(0)), question(0)...))
					continue
				}
				if seq != acked || len(content) == 0 && flags&fin == 0 {
					continue
				}
				ended = flags&fin != 0
				acked += uint32(len(content))
				stream = append(stream, content...)
				for len(stream) >= 2 && len(stream) >= 2+int(binary.BigEndian.Uint16(stream)) {
					end := 2 + int(binary.BigEndian.Uint16(stream))
					answered[binary.BigEndian.Uint16(stream[2:])] = true
					stream = stream[end:]
				}
				toStack <- fromPhone(protocolTCP, localDNS, tcpSegment(theApp, ack, 1001+uint32(tc.questions*(2+len(question(0)))), acked, nil))
			}
			require.Empty(t, stream)
			require.LessOrEqual(t, len(answered), tc.questions)
		})
	}
}
