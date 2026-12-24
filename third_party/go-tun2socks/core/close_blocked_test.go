package core

import (
	"testing"
	"time"
)

// PATCH (N-2). An upload to a server that has just died: the relay hangs in its write to the server and reads no more
// from the app. The next segment of the app then waits in Receive, and lwipMutex with it. Close must not wait for that.
func TestStackCloseWhileAnUploadIsStuck(t *testing.T) {
	ts := setupTCP(t)
	stuck := ts.connect() // nobody reads from this conn
	other := ts.connect()

	written := make(chan struct{})
	go func() {
		defer close(written)
		// The answer does not matter: the segment is lost with the stack.
		_, _ = ts.stack.Write(tcpPacket(stuck.src, stuck.dst, stuck.sport, stuck.dport, stuck.seq, stuck.serverSeq,
			tcpACK|tcpPSH, []byte("upload")))
	}()
	waitUntilLwipIsHeld(t)

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = ts.stack.Close()
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		_ = stuck.conn.sndPipeReader.Close() // or the clean-up of the test would hang as well
		t.Fatal("Close waits for an upload that nobody reads")
	}
	select {
	case <-written:
	case <-time.After(3 * time.Second):
		t.Fatal("the stuck segment did not come back")
	}
	assertReleased(t, stuck.conn, "after stack Close")
	assertReleased(t, other.conn, "after stack Close")
}

// waitUntilLwipIsHeld returns when somebody has kept lwipMutex for 100 ms on end.
func waitUntilLwipIsHeld(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	held := time.Now()
	for time.Since(held) < 100*time.Millisecond {
		if lwipMutex.TryLock() {
			lwipMutex.Unlock()
			held = time.Now()
		}
		if time.Now().After(deadline) {
			t.Fatal("the segment did not get stuck")
		}
		time.Sleep(time.Millisecond)
	}
}
