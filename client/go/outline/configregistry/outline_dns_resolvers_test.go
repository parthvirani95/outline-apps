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

package configregistry

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/transport"
)

const (
	cloudflare = "1.1.1.1:53"
	google     = "8.8.8.8:53"

	overUDP, overTCP = "udp", "tcp"

	noError, servFail, nxDomain, refused = 0, 2, 3, 5

	pathTime = 100 * time.Millisecond // there and back
)

// says is how a resolver treats a question. The zero value answers after pathTime.
type says struct {
	code   int
	silent bool
	broken bool          // no connection, no packet back
	after  time.Duration // more than pathTime
}

var silent = says{silent: true}

type asked struct {
	at        time.Duration // since the start of the test
	transport string
	resolver  string
	name      string
}

// fakeServer is the VPN server and the resolvers behind it.
type fakeServer struct {
	mu     sync.Mutex
	start  time.Time
	names  map[string]says // by resolver: a name of the user
	com    map[string]says // by resolver: the harmless question
	noUDP  bool
	asked  []asked
	others []string // what went to an address that is no resolver
	open   int      // connections and sockets
	peak   int
}

func newFakeServer() *fakeServer {
	return &fakeServer{start: time.Now(), names: map[string]says{}, com: map[string]says{}}
}

func (s *fakeServer) set(where map[string]says, resolver string, how says) {
	s.mu.Lock()
	defer s.mu.Unlock()
	where[resolver] = how
}

func (s *fakeServer) opened(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.open += n
	s.peak = max(s.peak, s.open)
}

func (s *fakeServer) connections() (open, peak int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.open, s.peak
}

// questions returns what was asked, without the UDP check of the session.
func (s *fakeServer) questions(name string) (found []asked) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, q := range s.asked {
		if q.name == name && (name != "com" || q.transport == overTCP) {
			found = append(found, q)
		}
	}
	return found
}

func (s *fakeServer) reply(overWhat, resolver string, question []byte) (says, []byte) {
	name := nameOf(question)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, asked{time.Since(s.start), overWhat, resolver, name})
	how := s.names[resolver]
	if name == "com" {
		how = s.com[resolver]
	}
	if overWhat == overUDP && name == "com" {
		how = says{} // the UDP check
	}
	reply := append(bytes.Clone(question), resolver[0]) // the last byte tells who it was
	reply[2] |= 0x80
	reply[3] = 0x80 | byte(how.code)
	how.after += pathTime
	return how, reply
}

func (s *fakeServer) dialer() *Dialer[transport.StreamConn] {
	return &Dialer[transport.StreamConn]{Dial: func(ctx context.Context, address string) (transport.StreamConn, error) {
		s.mu.Lock()
		_, known := map[string]bool{cloudflare: true, google: true}[address]
		how := s.names[address]
		if !known {
			s.others = append(s.others, overTCP+" "+address)
		}
		s.mu.Unlock()
		if !known {
			return nil, errors.New("not a resolver")
		}
		if how.broken {
			return nil, errors.New("connection to 192.0.2.77 with key SECRET refused")
		}
		here, there := net.Pipe()
		s.opened(1)
		go func() {
			defer s.opened(-1)
			defer there.Close()
			for {
				question, err := readFrame(there)
				if err != nil {
					return
				}
				how, reply := s.reply(overTCP, address, question)
				if how.silent {
					continue // reads on, so it sees the end
				}
				time.Sleep(how.after)
				if _, err := there.Write(dnsFrame(reply)); err != nil {
					return
				}
			}
		}()
		return pipeConn{here}, nil
	}}
}

type pipeConn struct{ net.Conn }

func (pipeConn) CloseRead() error  { return nil }
func (pipeConn) CloseWrite() error { return nil }

func (s *fakeServer) listener() *PacketListener { return &PacketListener{PacketListener: s} }

func (s *fakeServer) ListenPacket(context.Context) (net.PacketConn, error) {
	s.opened(1)
	return &fakeSocket{server: s, in: make(chan datagram, 8), closed: make(chan struct{})}, nil
}

type datagram struct {
	from    net.Addr
	content []byte
}

type fakeSocket struct {
	net.PacketConn
	server *fakeServer
	in     chan datagram
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	until  time.Time
}

func (c *fakeSocket) WriteTo(p []byte, to net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	address := to.String()
	if address != cloudflare && address != google {
		c.server.mu.Lock()
		c.server.others = append(c.server.others, overUDP+" "+address)
		c.server.mu.Unlock()
		c.in <- datagram{to, bytes.Clone(p)}
		return len(p), nil
	}
	if c.server.noUDP {
		return len(p), nil
	}
	how, reply := c.server.reply(overUDP, address, p)
	if how.broken {
		c.Close()
	} else if !how.silent {
		time.AfterFunc(how.after, func() {
			c.in <- datagram{net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.66:53")), reply} // a stranger
			wrong := bytes.Clone(reply)
			wrong[0]++
			c.in <- datagram{to, wrong}
			c.in <- datagram{to, reply}
		})
	}
	return len(p), nil
}

func (c *fakeSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	c.mu.Lock()
	until := c.until
	c.mu.Unlock()
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	select {
	case d := <-c.in:
		return copy(p, d.content), d.from, nil
	case <-timer.C:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *fakeSocket) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.until = t
	return nil
}

func (c *fakeSocket) Close() error {
	c.once.Do(func() { close(c.closed); c.server.opened(-1) })
	return nil
}

func question(id uint16, name string) []byte {
	q := binary.BigEndian.AppendUint16(nil, id)
	q = append(q, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for _, label := range strings.Split(name, ".") {
		q = append(append(q, byte(len(label))), label...)
	}
	return append(q, 0, 0, 1, 0, 1)
}

func nameOf(question []byte) string {
	var labels []string
	for rest := question[12:]; rest[0] != 0; rest = rest[1+rest[0]:] {
		labels = append(labels, string(rest[1:1+rest[0]]))
	}
	return strings.Join(labels, ".")
}

func readFrame(r io.Reader) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, err
	}
	message := make([]byte, binary.BigEndian.Uint16(length[:]))
	_, err := io.ReadFull(r, message)
	return message, err
}

// got is what the phone sees.
type got struct {
	code  int    // -1: nothing came
	from  string // the resolver whose reply it is
	after time.Duration
}

func gotReply(message []byte, after time.Duration) got {
	from := map[byte]string{'1': cloudflare, '8': google}[message[len(message)-1]]
	return got{int(message[3] & 0x0f), from, after}
}

var nothing = got{code: -1}

type receive func(p []byte, source netip.AddrPort) error

func (f receive) HandlePacket(p []byte, source netip.AddrPort) error { return f(p, source) }

// ask asks like the phone and waits up to 20 s. Over UDP it asks again over TCP when it is told to.
func ask(t *testing.T, pair *TransportPair, overWhat, name string) got {
	begin := time.Now()
	if overWhat == overUDP {
		sender, receiver, err := pair.PacketRelay.NewAssociation()
		require.NoError(t, err)
		replies := make(chan []byte, 8)
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = receiver.ReceivePackets(receive(func(p []byte, source netip.AddrPort) error {
				if source != linkLocalDNS {
					t.Errorf("a reply from %v", source)
				}
				replies <- bytes.Clone(p)
				return nil
			}))
		}()
		defer func() { sender.Close(); <-done }()
		require.NoError(t, sender.SendPacket(question(7, name), linkLocalDNS))
		select {
		case reply := <-replies:
			require.Equal(t, question(7, name)[:2], reply[:2])
			if reply[2]&0x02 != 0 {
				return ask(t, pair, overTCP, name)
			}
			return gotReply(reply, time.Since(begin))
		case <-time.After(20 * time.Second):
			return nothing
		}
	}
	conn, err := pair.DialStream(t.Context(), linkLocalDNS.String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write(dnsFrame(question(7, name)))
	require.NoError(t, err)
	require.NoError(t, conn.CloseWrite())
	reply, err := readFrame(conn)
	if err != nil {
		return got{code: -1, after: time.Since(begin)}
	}
	_, err = conn.Read(make([]byte, 1))
	require.Equal(t, io.EOF, err, "the end after the last reply")
	return gotReply(reply, time.Since(begin))
}

// session is a running tunnel: the start is over, and nobody waits for anything.
func session(t *testing.T, s *fakeServer) *TransportPair {
	pair, err := wrapTransportPairWithOutlineDNS(s.dialer(), s.listener())
	require.NoError(t, err)
	begin := time.Now()
	pair.PacketRelay.NotifyNetworkChanged()
	require.Zero(t, time.Since(begin), "the start does not wait")
	time.Sleep(20 * time.Second)
	synctest.Wait()
	t.Cleanup(pair.PacketRelay.EndSession)
	return pair
}

// bubble runs a test on its own clock. The minute at the end is for the fake resolvers that are still slow; what is left
// after it was left for ever, and fails the test.
func bubble(t *testing.T, test func(t *testing.T)) {
	synctest.Test(t, func(t *testing.T) {
		test(t)
		time.Sleep(time.Minute)
	})
}

// Both ways of the phone to a name: over UDP, and over a server without UDP, where the truncate relay sends it to TCP.
func everyWay(t *testing.T, test func(t *testing.T, s *fakeServer, way string)) {
	for name, noUDP := range map[string]bool{"udp": false, "server without udp": true} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				s := newFakeServer()
				s.noUDP = noUDP
				test(t, s, overUDP)
			})
		})
	}
	t.Run("tcp", func(t *testing.T) {
		bubble(t, func(t *testing.T) { test(t, newFakeServer(), overTCP) })
	})
}

func TestDNSOneQuestion(t *testing.T) {
	const s2 = 2 * time.Second
	for name, tc := range map[string]struct {
		first, other says
		want         got
		otherAsked   int
	}{
		"answers":                   {says{}, says{}, got{noError, cloudflare, pathTime}, 0},
		"no such name":              {says{code: nxDomain}, says{}, got{nxDomain, cloudflare, pathTime}, 0},
		"answers in 1.9 s":          {says{after: 1800 * time.Millisecond}, says{}, got{noError, cloudflare, 1900 * time.Millisecond}, 0},
		"refuses":                   {says{code: refused}, says{}, got{noError, google, 2 * pathTime}, 1},
		"fails":                     {says{code: servFail}, says{}, got{noError, google, 2 * pathTime}, 1},
		"silent":                    {silent, says{}, got{noError, google, s2 + pathTime}, 1},
		"refuses, no such name":     {says{code: refused}, says{code: nxDomain}, got{nxDomain, google, 2 * pathTime}, 1},
		"both refuse":               {says{code: refused}, says{code: refused}, got{refused, cloudflare, 2 * pathTime}, 1},
		"fails, refuses":            {says{code: servFail}, says{code: refused}, got{servFail, cloudflare, 2 * pathTime}, 1},
		"refuses, silent":           {says{code: refused}, silent, got{refused, cloudflare, s2 + pathTime}, 1},
		"silent, refuses":           {silent, says{code: refused}, got{refused, google, 2 * s2}, 1},
		"refuses late, silent":      {says{code: refused, after: 4 * time.Second}, silent, got{refused, cloudflare, 4*time.Second + pathTime}, 1},
		"answers late, silent":      {says{after: 4500 * time.Millisecond}, silent, got{noError, cloudflare, 4600 * time.Millisecond}, 1},
		"answers late, refuses":     {says{after: 3 * time.Second}, says{code: refused}, got{noError, cloudflare, 3*time.Second + pathTime}, 1},
		"both silent":               {silent, silent, nothing, 1},
		"answers late, other later": {says{after: s2}, says{after: s2}, got{noError, cloudflare, s2 + pathTime}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			everyWay(t, func(t *testing.T, s *fakeServer, way string) {
				s.names[cloudflare], s.names[google] = tc.first, tc.other
				pair := session(t, s)
				have := ask(t, pair, way, "a.example")
				if tc.want == nothing {
					require.Equal(t, -1, have.code)
					require.LessOrEqual(t, have.after, dnsTCPLimit)
				} else {
					require.Equal(t, tc.want, have)
				}
				byResolver := map[string]int{}
				for _, q := range s.questions("a.example") {
					byResolver[q.resolver]++
				}
				require.Equal(t, 1, byResolver[cloudflare])
				require.Equal(t, tc.otherAsked, byResolver[google], "the other one, once")
			})
		})
	}
}

// A site with a broken DNSSEC, or one lost packet, says nothing about the resolver.
func TestDNSOneBadNameChangesNothing(t *testing.T) {
	for _, how := range []says{{code: servFail}, {code: refused}, silent} {
		everyWay(t, func(t *testing.T, s *fakeServer, way string) {
			pair := session(t, s)
			time.Sleep(2 * time.Minute)
			s.set(s.names, cloudflare, how)
			require.Equal(t, google, ask(t, pair, way, "broken.example").from)
			s.set(s.names, cloudflare, says{})
			time.Sleep(10 * time.Second)
			require.Equal(t, got{noError, cloudflare, pathTime}, ask(t, pair, way, "good.example"))
			require.Len(t, s.questions("com"), 2, "at the start, and after the bad name")
			require.Len(t, s.questions("good.example"), 1)
		})
	}
}

func TestDNSTheHarmlessQuestionAtMostOnceAMinute(t *testing.T) {
	everyWay(t, func(t *testing.T, s *fakeServer, way string) {
		s.names[cloudflare] = says{code: servFail}
		pair := session(t, s)
		for range 100 { // 290 s
			require.Equal(t, got{noError, google, 2 * pathTime}, ask(t, pair, way, "broken.example"))
			time.Sleep(2700 * time.Millisecond)
		}
		checks := s.questions("com")
		require.Len(t, checks, 1+5, "the start, and once a minute")
		for i, q := range checks {
			require.Equal(t, cloudflare, q.resolver)
			if i > 0 {
				require.GreaterOrEqual(t, q.at-checks[i-1].at, time.Minute)
			}
		}
	})
}

func TestDNSTheResolverChangesInTheMiddle(t *testing.T) {
	for _, how := range []says{{code: refused}, {code: servFail}, silent} {
		everyWay(t, func(t *testing.T, s *fakeServer, way string) {
			pair := session(t, s)
			require.Equal(t, cloudflare, ask(t, pair, way, "a.example").from)
			time.Sleep(time.Minute)
			s.set(s.names, cloudflare, how)
			s.set(s.com, cloudflare, how)
			require.Equal(t, google, ask(t, pair, way, "b.example").from, "this question already")
			time.Sleep(5 * time.Second)
			require.Equal(t, got{noError, google, pathTime}, ask(t, pair, way, "c.example"))
			require.Len(t, s.questions("c.example"), 1, "the first one is not asked any more")

			// And back, when the present one refuses and the first one is well again.
			time.Sleep(time.Minute)
			s.set(s.names, cloudflare, says{})
			s.set(s.com, cloudflare, says{})
			s.set(s.names, google, how)
			s.set(s.com, google, how)
			require.Equal(t, cloudflare, ask(t, pair, way, "d.example").from)
			time.Sleep(5 * time.Second)
			require.Equal(t, got{noError, cloudflare, pathTime}, ask(t, pair, way, "e.example"))
			require.Len(t, s.questions("e.example"), 1)
		})
	}
}

func TestDNSTheStartFindsTheOneThatAnswers(t *testing.T) {
	for name, tc := range map[string]struct {
		first, other says
		want         string
		asked        int
	}{
		"first answers":   {says{}, says{}, cloudflare, 1},
		"no such name":    {says{code: nxDomain}, says{}, cloudflare, 1},
		"first refuses":   {says{code: refused}, says{}, google, 2},
		"first fails":     {says{code: servFail}, says{}, google, 2},
		"first is silent": {silent, says{}, google, 2},
		"first is slow":   {says{after: 3 * time.Second}, says{}, google, 2},
		"both refuse":     {says{code: refused}, says{code: refused}, cloudflare, 2},
		"both are silent": {silent, silent, cloudflare, 2},
	} {
		t.Run(name, func(t *testing.T) {
			everyWay(t, func(t *testing.T, s *fakeServer, way string) {
				s.com[cloudflare], s.com[google] = tc.first, tc.other
				pair := session(t, s)
				require.Len(t, s.questions("com"), tc.asked)
				require.Equal(t, got{noError, tc.want, pathTime}, ask(t, pair, way, "a.example"))
				require.Len(t, s.questions("a.example"), 1)

				// Another network: the list begins again with the first one.
				s.set(s.com, cloudflare, says{})
				pair.PacketRelay.NotifyNetworkChanged()
				time.Sleep(20 * time.Second)
				require.Equal(t, cloudflare, ask(t, pair, way, "b.example").from)
				require.Len(t, s.questions("com"), tc.asked+1)
			})
		})
	}
}

// Before the check of the start has ended, and while UDP is not proven yet.
func TestDNSNamesResolveWhileTheStartIsChecked(t *testing.T) {
	for _, way := range []string{overUDP, overTCP} {
		bubble(t, func(t *testing.T) {
			s := newFakeServer()
			s.names[cloudflare], s.com[cloudflare] = says{code: refused}, silent
			pair, err := wrapTransportPairWithOutlineDNS(s.dialer(), s.listener())
			require.NoError(t, err)
			pair.PacketRelay.NotifyNetworkChanged()
			require.Equal(t, got{noError, google, 2 * pathTime}, ask(t, pair, way, "a.example"))
			pair.PacketRelay.EndSession()
		})
	}
}

// The networks change faster than a check ends: only the last one counts, and one check runs at a time.
func TestDNSManyChangesOfTheNetwork(t *testing.T) {
	bubble(t, func(t *testing.T) {
		s := newFakeServer()
		s.com[cloudflare] = silent
		pair := session(t, s)
		for range 20 {
			pair.PacketRelay.NotifyNetworkChanged()
			time.Sleep(time.Second)
		}
		s.set(s.com, cloudflare, says{})
		pair.PacketRelay.NotifyNetworkChanged()
		time.Sleep(20 * time.Second)
		require.Equal(t, cloudflare, ask(t, pair, overUDP, "a.example").from)
	})
}

func TestDNSNoServerAtAll(t *testing.T) {
	bubble(t, func(t *testing.T) {
		s := newFakeServer()
		s.names[cloudflare], s.names[google] = says{broken: true}, says{broken: true}
		pair := session(t, s)
		require.Equal(t, got{code: -1}, ask(t, pair, overTCP, "a.example"))
		conn, err := pair.DialStream(t.Context(), linkLocalDNS.String())
		require.NoError(t, err)
		begin := time.Now()
		_, err = conn.Write(dnsFrame(question(7, "a.example")))
		require.NoError(t, err)
		_, err = conn.Read(make([]byte, 1))
		require.Equal(t, io.EOF, err)
		require.Zero(t, time.Since(begin), "the phone sees it at once, also when it has not closed its side")
		require.Equal(t, -1, ask(t, pair, overUDP, "a.example").code)
	})
}

// A socket that ends after a refusal does not swallow it.
func TestDNSTheSocketEndsAfterARefusal(t *testing.T) {
	bubble(t, func(t *testing.T) {
		s := newFakeServer()
		s.names[cloudflare], s.names[google] = says{code: refused}, says{broken: true}
		pair := session(t, s)
		require.Equal(t, got{refused, cloudflare, pathTime}, ask(t, pair, overUDP, "a.example"))
	})
}

func TestDNSOnlyTheLocalAddressIsTouched(t *testing.T) {
	bubble(t, func(t *testing.T) {
		s := newFakeServer()
		pair := session(t, s)
		for _, address := range []string{"9.9.9.9:53", "169.254.113.53:853", "169.254.113.54:53", "192.0.2.1:443"} {
			_, err := pair.DialStream(t.Context(), address)
			require.ErrorContains(t, err, "not a resolver")

			sender, receiver, err := pair.PacketRelay.NewAssociation()
			require.NoError(t, err)
			packet := question(9, "a.example")
			require.NoError(t, sender.SendPacket(packet, netip.MustParseAddrPort(address)))
			packets := 0
			require.NoError(t, receiver.ReceivePackets(receive(func(p []byte, source netip.AddrPort) error {
				packets++
				require.Equal(t, address, source.String())
				require.Equal(t, packet, p)
				return sender.Close()
			})))
			require.Equal(t, 1, packets)
			require.Equal(t, []string{"tcp " + address, "udp " + address}, s.others)
			s.others = nil
		}
		// The phone asks the first resolver itself, and is refused: its own business.
		s.names[cloudflare] = says{code: refused}
		conn, err := pair.DialStream(t.Context(), cloudflare)
		require.NoError(t, err)
		defer conn.Close()
		_, err = conn.Write(dnsFrame(question(9, "b.example")))
		require.NoError(t, err)
		reply, err := readFrame(conn)
		require.NoError(t, err)
		require.Equal(t, got{refused, cloudflare, 0}, gotReply(reply, 0))
		require.Len(t, s.questions("b.example"), 1)
	})
}

// Several questions on one connection, in pieces, each with its own reply; the slow one does not hold the others up.
func TestDNSManyQuestionsOnOneConnection(t *testing.T) {
	bubble(t, func(t *testing.T) {
		s := newFakeServer()
		s.names[cloudflare] = says{code: refused}
		pair := session(t, s)
		conn, err := pair.DialStream(t.Context(), linkLocalDNS.String())
		require.NoError(t, err)
		var all []byte
		for id := range 50 {
			all = append(all, dnsFrame(question(uint16(id), "a.example"))...)
		}
		begin := time.Now()
		phone, questions := net.Pipe()
		go func() {
			for ; len(all) > 0; all = all[min(7, len(all)):] {
				questions.Write(all[:min(7, len(all))])
			}
			questions.Close()
		}()
		go func() { // like the relay of the network stack
			io.Copy(conn, phone)
			conn.CloseWrite()
		}()
		var replies bytes.Buffer
		_, err = io.Copy(&replies, conn)
		require.NoError(t, err)
		conn.CloseRead()
		seen := map[uint16]bool{}
		for replies.Len() > 0 {
			reply, err := readFrame(&replies)
			require.NoError(t, err)
			require.Equal(t, google, gotReply(reply, 0).from)
			seen[binary.BigEndian.Uint16(reply)] = true
		}
		require.Len(t, seen, 50)
		require.Equal(t, 13*2*pathTime, time.Since(begin), "four at a time")
		_, peak := s.connections()
		require.LessOrEqual(t, peak, 2*dnsTCPQuestions)
	})
}

// The network stack hands the questions over while it holds its lock: a Write that waits stops the whole tunnel.
func TestDNSAWriteNeverWaits(t *testing.T) {
	for name, tc := range map[string]struct {
		how              says
		questions, taken int
		end              time.Duration // of the connection, for a phone that does not close its side
	}{
		"answers":             {says{}, 100, 100, dnsTCPIdle},
		"too many":            {says{}, 1000, 4 + dnsTCPWaiting/len(question(0, "a.example")), 77 * pathTime},
		"silent":              {silent, 100, 0, dnsTCPLimit},
		"silent and too many": {silent, 1000, 0, dnsTCPLimit},
		"slow":                {says{after: 950 * time.Millisecond}, 100, 36, dnsTCPLimit}, // the wait counts too
	} {
		t.Run(name, func(t *testing.T) {
			bubble(t, func(t *testing.T) {
				s := newFakeServer()
				s.names[cloudflare], s.names[google] = tc.how, tc.how
				pair := session(t, s)
				conn, err := pair.DialStream(t.Context(), linkLocalDNS.String())
				require.NoError(t, err)
				defer conn.Close()
				begin := time.Now()
				for id := range tc.questions {
					_, err := conn.Write(dnsFrame(question(uint16(id), "a.example")))
					require.NoError(t, err)
				}
				require.Zero(t, time.Since(begin))
				seen := map[uint16]bool{}
				for {
					reply, err := readFrame(conn)
					if err != nil {
						require.Equal(t, io.EOF, err)
						break
					}
					seen[binary.BigEndian.Uint16(reply)] = true
				}
				require.Len(t, seen, tc.taken)
				require.Equal(t, tc.end, time.Since(begin))
				_, err = conn.Write(dnsFrame(question(1, "a.example")))
				require.Error(t, err)
				_, peak := s.connections()
				require.LessOrEqual(t, peak, 2*dnsTCPQuestions)
			})
		})
	}
}

// A connection that lives long takes as many as a new one: what has been answered gives its place back.
func TestDNSOneConnectionForLong(t *testing.T) {
	bubble(t, func(t *testing.T) {
		conn, err := session(t, newFakeServer()).DialStream(t.Context(), linkLocalDNS.String())
		require.NoError(t, err)
		defer conn.Close()
		for range 20 {
			for id := range 50 {
				_, err := conn.Write(dnsFrame(question(uint16(id), "a.example")))
				require.NoError(t, err)
			}
			for range 50 {
				_, err := readFrame(conn)
				require.NoError(t, err)
			}
		}
	})
}

// What is no question of a phone is not collected either.
func TestDNSATooLongQuestion(t *testing.T) {
	bubble(t, func(t *testing.T) {
		conn, err := session(t, newFakeServer()).DialStream(t.Context(), linkLocalDNS.String())
		require.NoError(t, err)
		_, err = conn.Write([]byte{0xff, 0xff, 1})
		require.Error(t, err)
		_, err = conn.Read(make([]byte, 1))
		require.Equal(t, io.EOF, err)
	})
}

// A phone that takes no reply keeps nothing alive; bubble fails when a goroutine is left.
func TestDNSNobodyTakesTheReplies(t *testing.T) {
	bubble(t, func(t *testing.T) {
		pair := session(t, newFakeServer())
		conn, err := pair.DialStream(t.Context(), linkLocalDNS.String())
		require.NoError(t, err)
		for id := range 20 {
			_, err := conn.Write(dnsFrame(question(uint16(id), "a.example")))
			require.NoError(t, err)
		}
		time.Sleep(dnsTCPLimit)
		synctest.Wait()
		_, err = conn.Read(make([]byte, 1))
		require.Equal(t, io.EOF, err)
	})
}

func TestDNSAConnectionWithoutQuestions(t *testing.T) {
	bubble(t, func(t *testing.T) {
		pair := session(t, newFakeServer())
		begin := time.Now()
		conn, err := pair.DialStream(t.Context(), linkLocalDNS.String())
		require.NoError(t, err)
		time.Sleep(10 * time.Second)
		_, err = conn.Write(dnsFrame(question(1, "a.example")))
		require.NoError(t, err)
		_, err = readFrame(conn)
		require.NoError(t, err)
		_, err = conn.Read(make([]byte, 1))
		require.Equal(t, io.EOF, err)
		require.Equal(t, 10*time.Second+dnsTCPIdle, time.Since(begin))
		_, err = conn.Write(dnsFrame(question(1, "a.example")))
		require.Error(t, err)

		conn, err = pair.DialStream(t.Context(), linkLocalDNS.String())
		require.NoError(t, err)
		_, err = conn.Write([]byte{0, 3, 1, 2, 3})
		require.Error(t, err, "that is no question")
		_, err = conn.Read(make([]byte, 1))
		require.Equal(t, io.EOF, err)
	})
}

// Many at once from many goroutines, for the race detector, while the network changes; then nothing is left.
func TestDNSManyAtOnce(t *testing.T) {
	everyWay(t, func(t *testing.T, s *fakeServer, way string) {
		s.names[cloudflare] = says{code: refused}
		pair := session(t, s)
		var wg sync.WaitGroup
		for range 200 {
			wg.Go(func() {
				if have := ask(t, pair, way, "a.example"); have.code != noError {
					t.Errorf("no answer: %v", have)
				}
			})
		}
		wg.Go(func() {
			for range 10 {
				pair.PacketRelay.NotifyNetworkChanged()
				time.Sleep(10 * time.Millisecond)
			}
		})
		wg.Wait()
		time.Sleep(20 * time.Second)
		open, _ := s.connections()
		require.Zero(t, open, "a connection or socket is left")
	})
}

// How much one question costs while both resolvers are silent, the worst case.
func TestDNSGoroutinesOfAQuestion(t *testing.T) {
	for way, most := range map[string]int{overUDP: 2, overTCP: 3} {
		bubble(t, func(t *testing.T) {
			s := newFakeServer()
			s.names[cloudflare], s.names[google] = silent, silent
			pair := session(t, s)
			before := runtime.NumGoroutine()
			const questions = 100
			for range questions {
				go ask(t, pair, way, "a.example")
			}
			time.Sleep(3 * time.Second)
			synctest.Wait()
			// The phone of the test has one goroutine for a question over TCP and two over UDP, and the fake server has one
			// for a connection: two for a question over TCP.
			mine := (runtime.NumGoroutine()-before)/questions - map[string]int{overUDP: 2, overTCP: 3}[way]
			require.LessOrEqual(t, mine, most)
			time.Sleep(time.Minute)
		})
	}
}

func TestDNSTheTunnelEndsInTheMiddle(t *testing.T) {
	everyWay(t, func(t *testing.T, s *fakeServer, way string) {
		s.names[cloudflare], s.names[google] = silent, silent
		s.com[cloudflare], s.com[google] = silent, silent
		pair := session(t, s)
		time.Sleep(2 * time.Minute)
		for range 20 {
			go ask(t, pair, way, "a.example")
		}
		idle, err := pair.DialStream(t.Context(), linkLocalDNS.String())
		require.NoError(t, err)
		time.Sleep(2500 * time.Millisecond) // the other one is asked, and the harmless question is under way
		synctest.Wait()
		open, _ := s.connections()
		require.NotZero(t, open)
		checks := len(s.questions("com"))
		pair.PacketRelay.EndSession()
		synctest.Wait()
		open, _ = s.connections()
		require.Zero(t, open, "everything ends at once")
		_, err = idle.Read(make([]byte, 1))
		require.Equal(t, io.EOF, err)
		time.Sleep(2 * time.Minute)
		require.Len(t, s.questions("com"), checks, "no question after the end")

		// The same client connects again.
		for _, resolver := range []string{cloudflare, google} {
			s.set(s.names, resolver, says{})
			s.set(s.com, resolver, says{})
		}
		pair.PacketRelay.NotifyNetworkChanged()
		time.Sleep(20 * time.Second)
		require.Equal(t, got{noError, cloudflare, pathTime}, ask(t, pair, way, "b.example"))
	})
}

func TestDNSNoNameAndNoServerInTheLog(t *testing.T) {
	var log bytes.Buffer
	old := slog.Default()
	defer slog.SetDefault(old)
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	everyWay(t, func(t *testing.T, s *fakeServer, way string) {
		pair := session(t, s)
		time.Sleep(time.Minute)
		for _, how := range []says{{broken: true}, {code: refused}} {
			s.set(s.names, cloudflare, how)
			s.set(s.com, cloudflare, how)
			ask(t, pair, way, "secret-name.example")
			time.Sleep(time.Minute)
		}
	})
	require.Contains(t, log.String(), `msg="DNS resolver changed" number=2`)
	for _, secret := range []string{"secret-name", "example", "192.0.2.77", "SECRET"} {
		require.NotContains(t, log.String(), secret)
	}
}
