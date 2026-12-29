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
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"time"

	"golang.getoutline.org/sdk/network/packetrelay"
	"golang.getoutline.org/sdk/transport"
)

const (
	// dnsPatience is how long a resolver may be silent before the other one is asked too, and how long the other one
	// then has before a refusal goes to the phone as it is: at most 4 s in all. Android gives a question up after 5 s.
	dnsPatience = 2 * time.Second
	// A late answer is still handed on until then. For UDP it is the limit that the relay has always had; over TCP
	// there was none, and a slow network needs a few round trips more.
	dnsUDPLimit = 5 * time.Second
	dnsTCPLimit = 10 * time.Second
	// dnsTCPIdle ends a connection of the phone that asks nothing more.
	dnsTCPIdle = 15 * time.Second
	// dnsTCPQuestions is how many questions of one connection are under way at once; the next ones wait, up to
	// dnsTCPWaiting bytes: about 280 questions of a phone. With more, the connection answers what it has taken, and ends.
	dnsTCPQuestions = 4
	dnsTCPWaiting   = 8 * 1024
	// dnsCheckInterval is the shortest time between two checks that a badly answered name causes.
	dnsCheckInterval = time.Minute
)

const (
	dnsHeaderLen     = 12
	dnsRCodeServFail = 2
	dnsRCodeRefused  = 5
)

// dnsHarmlessQuestion asks for the address of "com": no name of the user, and every honest resolver answers it.
var dnsHarmlessQuestion = []byte{
	0x4f, 0x4c, // ID
	1, 0, // recursion desired
	0, 1, 0, 0, 0, 0, 0, 0, // one question
	3, 'c', 'o', 'm', 0,
	0, 1, 0, 1, // A, IN
}

// isDNSReply says whether message is a reply to question, and has a whole header. The question must have one.
func isDNSReply(question, message []byte) bool {
	return len(message) >= dnsHeaderLen && message[2]&0x80 != 0 && bytes.Equal(message[:2], question[:2])
}

// isDNSAnswer says whether a reply is worth handing on at once. "This name does not exist" is an answer.
func isDNSAnswer(reply []byte) bool {
	rcode := reply[3] & 0x0f
	return rcode != dnsRCodeServFail && rcode != dnsRCodeRefused
}

// dnsResolvers decides which of the [outlineDNSResolvers] answers the questions of the phone.
//
// A question that the present resolver refuses, fails or leaves unanswered goes to the other one, once. That alone
// changes nothing for the next question: a site with a broken DNSSEC fails at every honest resolver. The present
// resolver changes only when it does not answer the harmless question either.
type dnsResolvers struct {
	dial DialFunc[transport.StreamConn]

	mu         sync.Mutex
	session    context.Context // the questions and the check end with it
	endSession context.CancelFunc
	present    int       // index in outlineDNSResolvers
	checked    time.Time // when the last check began
	stopCheck  context.CancelFunc
}

func newDNSResolvers(dial DialFunc[transport.StreamConn]) *dnsResolvers {
	r := &dnsResolvers{dial: dial, stopCheck: func() {}}
	r.session, r.endSession = context.WithCancel(context.Background())
	return r
}

// now returns the present resolver and the context of the session.
func (r *dnsResolvers) now() (int, context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.present, r.session
}

// networkChanged is called at the start of a session and after every change of the network. It does not wait.
func (r *dnsResolvers) networkChanged() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.session.Err() != nil {
		r.session, r.endSession = context.WithCancel(context.Background())
	}
	r.checkLocked(0)
}

// end ends every question and the check. The next networkChanged begins a new session.
func (r *dnsResolvers) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.endSession()
}

// doubt is called when resolver gave no answer to a question of the phone.
func (r *dnsResolvers) doubt(resolver int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if resolver == r.present && time.Since(r.checked) >= dnsCheckInterval && r.session.Err() == nil {
		r.checkLocked(resolver)
	}
}

// checkLocked asks the harmless question, first the given resolver and then the other one, and takes the first that
// answers. If none does, everything stays as it is.
func (r *dnsResolvers) checkLocked(first int) {
	r.stopCheck() // it asked over the network of before
	r.checked = time.Now()
	ctx, cancel := context.WithCancel(r.session)
	r.stopCheck = cancel
	go func() {
		defer cancel()
		for _, resolver := range []int{first, 1 - first} {
			askCtx, askCancel := context.WithTimeout(ctx, dnsPatience)
			reply := r.askTCP(askCtx, resolver, dnsHarmlessQuestion)
			askCancel()
			if reply != nil && isDNSAnswer(reply) {
				r.use(ctx, resolver)
				return
			}
		}
	}()
}

func (r *dnsResolvers) use(ctx context.Context, resolver int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() == nil && r.present != resolver {
		r.present = resolver
		slog.Info("DNS resolver changed", "number", resolver+1)
	}
}

// askTCP asks one resolver one question on a connection of its own. It returns nil when no reply came before ctx ended.
func (r *dnsResolvers) askTCP(ctx context.Context, resolver int, question []byte) []byte {
	if ctx.Err() != nil {
		return nil // not every dialer looks at it
	}
	conn, err := r.dial(ctx, outlineDNSResolvers[resolver].String())
	if err != nil {
		return nil
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if _, err := conn.Write(dnsFrame(question)); err != nil {
		return nil
	}
	var length [2]byte
	if _, err := io.ReadFull(conn, length[:]); err != nil {
		return nil
	}
	reply := make([]byte, binary.BigEndian.Uint16(length[:]))
	if _, err := io.ReadFull(conn, reply); err != nil || !isDNSReply(question, reply) {
		return nil
	}
	return reply
}

// dnsFrame puts the length before a message, as DNS over TCP wants it.
func dnsFrame(message []byte) []byte {
	return append(binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(message)), uint16(len(message))), message...)
}

// dnsReply is what came back from a resolver; no message means that none will come.
type dnsReply struct {
	from    int
	message []byte
}

// resolve waits for the reply to a question that the resolver first has just been asked, and returns what the phone
// gets; nil if there is nothing. askOther asks the other resolver, whose reply comes over the same channel. A closed
// channel means that no reply will come any more.
func (r *dnsResolvers) resolve(ctx context.Context, first int, askOther func() error, replies <-chan dnsReply) []byte {
	var refusals [2][]byte
	var done [2]bool
	other, otherAsked, waited := 1-first, false, false
	patience := time.NewTimer(dnsPatience)
	defer patience.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-patience.C:
			waited = true
		case reply, open := <-replies:
			if !open {
				done = [2]bool{true, true}
				replies = nil
				break
			}
			if reply.message != nil && isDNSAnswer(reply.message) {
				return reply.message
			}
			refusals[reply.from], done[reply.from] = reply.message, true
		}
		if ctx.Err() != nil {
			return nil // what came back then says nothing about the resolver
		}
		if !otherAsked && (done[first] || waited) {
			otherAsked, waited = true, false
			patience.Reset(dnsPatience)
			r.doubt(first)
			if askOther() != nil {
				done[other] = true
			}
		}
		if otherAsked && (waited || done[first] && done[other]) {
			if refusals[first] != nil {
				return refusals[first]
			}
			if refusals[other] != nil || done[first] && done[other] {
				return refusals[other]
			}
			// Both are silent: a late answer is better than none.
		}
	}
}

// dnsPacketRelay is the relay of the intercepted questions over UDP. An association carries one question, as
// dnsintercept uses it: SendPacket once, then ReceivePackets. Both resolvers are asked from the same socket.
type dnsPacketRelay struct {
	resolvers *dnsResolvers
	base      packetrelay.PacketRelay
}

func (d *dnsPacketRelay) NewAssociation() (packetrelay.PacketSender, packetrelay.PacketReceiver, error) {
	sender, receiver, err := d.base.NewAssociation()
	if err != nil {
		return nil, nil, err
	}
	a := &dnsAssociation{resolvers: d.resolvers, sender: sender, receiver: receiver}
	first, session := d.resolvers.now()
	a.first = first
	a.ctx, a.cancel = context.WithTimeout(session, dnsUDPLimit)
	return a, a, nil
}

type dnsAssociation struct {
	resolvers *dnsResolvers
	sender    packetrelay.PacketSender
	receiver  packetrelay.PacketReceiver
	ctx       context.Context
	cancel    context.CancelFunc
	first     int
	question  []byte
}

// SendPacket asks the present resolver, whatever the destination says.
func (a *dnsAssociation) SendPacket(p []byte, _ netip.AddrPort) error {
	if len(p) < dnsHeaderLen {
		return io.ErrUnexpectedEOF
	}
	a.question = bytes.Clone(p)
	return a.sender.SendPacket(a.question, outlineDNSResolvers[a.first])
}

func (a *dnsAssociation) Close() error {
	a.cancel()
	return a.sender.Close()
}

func (a *dnsAssociation) ReceivePackets(handler packetrelay.PacketHandler) error {
	defer a.Close() // ends the goroutine below too
	replies := make(chan dnsReply, 2)
	go func() {
		defer close(replies)
		_ = a.receiver.ReceivePackets(&dnsReplyHandler{a, replies})
	}()
	reply := a.resolvers.resolve(a.ctx, a.first, func() error {
		return a.sender.SendPacket(a.question, outlineDNSResolvers[1-a.first])
	}, replies)
	if reply == nil {
		return nil
	}
	return handler.HandlePacket(reply, outlineDNSResolvers[a.first])
}

// dnsReplyHandler takes the packets of an association that are a reply of one of the resolvers.
type dnsReplyHandler struct {
	a       *dnsAssociation
	replies chan<- dnsReply
}

func (h *dnsReplyHandler) HandlePacket(p []byte, source netip.AddrPort) error {
	source = netip.AddrPortFrom(source.Addr().Unmap(), source.Port())
	for i, resolver := range outlineDNSResolvers {
		if source == resolver && isDNSReply(h.a.question, p) {
			select {
			case h.replies <- dnsReply{i, bytes.Clone(p)}:
			case <-h.a.ctx.Done():
				return packetrelay.ErrClosed
			}
		}
	}
	return nil
}

// dnsConn is what the phone reaches when it opens a TCP connection to the local address: questions are written to it,
// and their replies are read from it, in the order in which they come. Every question has its own connection to the
// resolver, which only one of several questions on one connection of the phone notices.
//
// Write and ReadFrom never wait for an answer: the network stack hands the bytes of the phone over while it holds the
// lock that every packet of every app needs, also the replies of this connection.
type dnsConn struct {
	resolvers *dnsResolvers
	ctx       context.Context // ends with the connection or the session; then a reader gets io.EOF
	cancel    context.CancelFunc
	replies   chan []byte
	idle      *time.Timer
	rest      []byte // of a reply that Read has not given out yet

	mu           sync.Mutex // never held while anything waits
	begun        []byte     // the part of a question that has come so far
	finished     bool       // no question is taken any more
	underWay     int
	waiting      []dnsQuestion
	waitingBytes int
}

type dnsQuestion struct {
	message []byte
	until   time.Time // the time that it waits counts too
}

var _ transport.StreamConn = (*dnsConn)(nil)
var _ io.WriterTo = (*dnsConn)(nil)
var _ io.ReaderFrom = (*dnsConn)(nil)

func newDNSConn(resolvers *dnsResolvers) *dnsConn {
	c := &dnsConn{resolvers: resolvers, replies: make(chan []byte)}
	_, session := resolvers.now()
	c.ctx, c.cancel = context.WithCancel(session)
	c.mu.Lock() // finishLocked reads idle, and the timer may be faster than this assignment
	defer c.mu.Unlock()
	c.idle = time.AfterFunc(dnsTCPIdle, c.finish)
	return c
}

// Write takes the questions in p. While the last answers of a finished connection are still due it throws p away: an
// error would make the network stack reset the connection, and the phone would lose them.
func (c *dnsConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.finished {
		c.idle.Reset(dnsTCPIdle)
		c.begun = append(c.begun, p...)
		c.takeLocked()
	}
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	return len(p), nil
}

// takeLocked takes every whole question that has come. What is no question, or too much, finishes the connection.
func (c *dnsConn) takeLocked() {
	for len(c.begun) >= 2 {
		length := int(binary.BigEndian.Uint16(c.begun))
		if length < dnsHeaderLen || c.waitingBytes+length > dnsTCPWaiting {
			c.begun = nil
			c.finishLocked()
			return
		}
		if len(c.begun) < 2+length {
			return
		}
		question := dnsQuestion{bytes.Clone(c.begun[2 : 2+length]), time.Now().Add(dnsTCPLimit)}
		c.begun = c.begun[2+length:]
		if c.underWay < dnsTCPQuestions {
			c.underWay++
			go c.work(question)
		} else {
			c.waiting = append(c.waiting, question)
			c.waitingBytes += length
		}
	}
}

// work answers a question, and then the waiting ones, one after the other.
func (c *dnsConn) work(question dnsQuestion) {
	for more := true; more; question, more = c.nextQuestion() {
		if !c.answer(question) {
			c.finish() // the phone sees that nothing comes, as soon as the others have their answer
		}
	}
}

func (c *dnsConn) nextQuestion() (dnsQuestion, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.waiting) == 0 {
		c.underWay--
		c.endIfFinishedLocked()
		return dnsQuestion{}, false
	}
	question := c.waiting[0]
	c.waiting = slices.Delete(c.waiting, 0, 1)
	c.waitingBytes -= len(question.message)
	return question, true
}

// answer returns false when the phone got no reply: there is none, or the phone does not take it.
func (c *dnsConn) answer(question dnsQuestion) bool {
	ctx, cancel := context.WithDeadline(c.ctx, question.until)
	defer cancel() // ends the connections to the resolvers
	replies := make(chan dnsReply, 2)
	ask := func(resolver int) {
		replies <- dnsReply{resolver, c.resolvers.askTCP(ctx, resolver, question.message)}
	}
	first, _ := c.resolvers.now()
	go ask(first)
	reply := c.resolvers.resolve(ctx, first, func() error { go ask(1 - first); return nil }, replies)
	if reply == nil {
		return false
	}
	select {
	case c.replies <- dnsFrame(reply):
		return true
	case <-ctx.Done():
		return false
	}
}

// finish lets the questions that have been taken end, and takes no more.
func (c *dnsConn) finish() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.finishLocked()
}

func (c *dnsConn) finishLocked() {
	c.idle.Stop()
	c.finished = true
	c.endIfFinishedLocked()
}

func (c *dnsConn) endIfFinishedLocked() {
	if c.finished && c.underWay == 0 {
		c.cancel()
	}
}

func (c *dnsConn) next() ([]byte, error) {
	select {
	case reply := <-c.replies:
		return reply, nil
	case <-c.ctx.Done():
		return nil, io.EOF
	}
}

func (c *dnsConn) Read(p []byte) (int, error) {
	if len(c.rest) == 0 {
		var err error
		if c.rest, err = c.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

// WriteTo spares [io.Copy] its buffer of 32 KB; an iPhone gives the whole tunnel 50 MB.
func (c *dnsConn) WriteTo(w io.Writer) (total int64, err error) {
	for {
		reply, err := c.next()
		if err != nil {
			return total, nil
		}
		n, err := w.Write(reply)
		total += int64(n)
		if err != nil {
			return total, err
		}
	}
}

// ReadFrom does the same for the other way; questions are short.
func (c *dnsConn) ReadFrom(r io.Reader) (total int64, err error) {
	buf := make([]byte, 512)
	for {
		n, err := r.Read(buf)
		total += int64(n)
		if n > 0 {
			if _, err := c.Write(buf[:n]); err != nil {
				return total, err
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func (c *dnsConn) CloseWrite() error {
	c.finish()
	return nil
}

// CloseRead ends everything: without a reader no question needs a reply.
func (c *dnsConn) CloseRead() error { return c.Close() }

func (c *dnsConn) Close() error {
	c.finish()
	c.cancel()
	return nil
}

func (c *dnsConn) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (c *dnsConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(linkLocalDNS) }

func (c *dnsConn) SetDeadline(time.Time) error      { return os.ErrNoDeadline }
func (c *dnsConn) SetReadDeadline(time.Time) error  { return os.ErrNoDeadline }
func (c *dnsConn) SetWriteDeadline(time.Time) error { return os.ErrNoDeadline }
