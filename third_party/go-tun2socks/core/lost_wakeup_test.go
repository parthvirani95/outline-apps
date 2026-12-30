package core

import (
	"errors"
	"io"
	"testing"
	"time"
)

// PATCH (N-3). Write gave up lwipMutex and only then began to wait. A wake-up in between woke nobody, and the download
// stood until the next poll of lwIP, up to 4 s. These tests let the event happen in exactly that gap, so they do not
// depend on luck: with the condition variable of v1.17.0 they are red every time.

// Well under the poll: polltmr begins at zero with each acknowledgement, and the poll comes 3.5 to 4 s after it.
const soonerThanThePoll = 2 * time.Second

type written struct {
	n    int
	err  error
	took time.Duration // since the end of the gap
}

// writeAndMeanwhile writes twice the send buffer of lwIP, so that Write has to wait once, and runs meanwhile in the gap
// before that wait. It returns what Write returned.
func writeAndMeanwhile(t *testing.T, p *tcpPeer, meanwhile func() error) written {
	t.Helper()
	lwipMutex.Lock()
	sendBuffer := int(p.conn.pcb.snd_buf)
	lwipMutex.Unlock()

	inGap := make(chan error, 1)
	var gapEnded time.Time // only touched by the goroutine of Write
	beforeWriteWait = func(conn *tcpConn) {
		if conn != p.conn || !gapEnded.IsZero() {
			return
		}
		err := meanwhile()
		gapEnded = time.Now()
		inGap <- err
	}

	done := make(chan written, 1)
	go func() {
		n, err := p.conn.Write(make([]byte, 2*sendBuffer))
		done <- written{n, err, time.Since(gapEnded)}
	}()
	select {
	case err := <-inGap:
		if err != nil {
			t.Fatalf("in the gap: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Write did not have to wait: the test no longer exercises the gap")
	}
	select {
	case w := <-done:
		beforeWriteWait = nil
		return w
	case <-time.After(10 * time.Second):
		t.Fatal("Write still waits 10 s after the event: the wake-up is lost for good")
	}
	panic("unreachable")
}

// acknowledge takes the segments that lwIP has sent and acknowledges them, until size bytes have come. Unlike
// tcpPeer.send it never calls t.Fatal, since it runs on the goroutine of Write.
func (p *tcpPeer) acknowledge(size int) error {
	base := p.serverSeq
	for int(p.serverSeq-base) < size {
		progress := false
		for more := true; more; {
			select {
			case pkt := <-p.ts.out:
				port, _, seq, _, ok := parseTCP(pkt)
				if !ok || port != p.sport {
					continue
				}
				tcp := pkt[int(pkt[0]&0x0f)*4:]
				if end := seq + uint32(len(tcp)-int(tcp[12]>>4)*4); int32(end-p.serverSeq) > 0 {
					p.serverSeq, progress = end, true
				}
			default:
				more = false
			}
		}
		if !progress {
			return errors.New("lwIP sends no more, but not everything has come")
		}
		if _, err := p.ts.stack.Write(tcpPacket(p.src, p.dst, p.sport, p.dport, p.seq, p.serverSeq, tcpACK, nil)); err != nil {
			return err
		}
	}
	return nil
}

func TestWriteKeepsAWakeUpThatComesBeforeItWaits(t *testing.T) {
	ts := setupTCP(t)
	p := ts.connect()
	lwipMutex.Lock()
	sendBuffer := int(p.conn.pcb.snd_buf)
	lwipMutex.Unlock()

	// The app acknowledges all that is out, so no later acknowledgement can help.
	w := writeAndMeanwhile(t, p, func() error { return p.acknowledge(sendBuffer) })
	if w.err != nil || w.n != 2*sendBuffer {
		t.Fatalf("Write returned %d, %v; want %d, nil", w.n, w.err, 2*sendBuffer)
	}
	if w.took > soonerThanThePoll {
		t.Fatalf("everything was acknowledged before Write began to wait, and it stood for %v all the same", w.took)
	}
}

func TestWriteEndsWhenTheConnectionEndsBeforeItWaits(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(*tcpPeer) error
	}{
		{"aborted", func(p *tcpPeer) error { p.conn.Abort(); return nil }},
		{"closed by the handler", func(p *tcpPeer) error { return p.conn.Close() }},
		{"reset by the app", func(p *tcpPeer) error {
			_, err := p.ts.stack.Write(tcpPacket(p.src, p.dst, p.sport, p.dport, p.seq, p.serverSeq, tcpRST|tcpACK, nil))
			return err
		}},
		{"stack closed", func(p *tcpPeer) error { return p.ts.stack.Close() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := setupTCP(t).connect()
			w := writeAndMeanwhile(t, p, func() error { return tc.end(p) })
			if !errors.Is(w.err, io.ErrClosedPipe) {
				t.Fatalf("Write returned %d, %v; want io.ErrClosedPipe", w.n, w.err)
			}
			if w.took > soonerThanThePoll {
				t.Fatalf("Write ended %v after the connection", w.took)
			}
		})
	}
}

// The channel has one place, so one sign wakes one Write. A second one must end all the same.
func TestTwoWritesEndWithTheConnection(t *testing.T) {
	p := setupTCP(t).connect()
	second := make(chan error, 1)
	w := writeAndMeanwhile(t, p, func() error {
		go func() {
			_, err := p.conn.Write([]byte("second"))
			second <- err
		}()
		p.conn.Abort()
		return nil
	})
	if !errors.Is(w.err, io.ErrClosedPipe) {
		t.Fatalf("the first Write returned %v; want io.ErrClosedPipe", w.err)
	}
	select {
	case err := <-second:
		if !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("the second Write returned %v; want io.ErrClosedPipe", err)
		}
	case <-time.After(soonerThanThePoll):
		t.Fatal("the second Write still waits")
	}
}
