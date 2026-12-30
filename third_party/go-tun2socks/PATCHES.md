# Local patches to go-tun2socks v1.17.0 (OutlineFoundation)

This directory is `github.com/OutlineFoundation/go-tun2socks@v1.17.0` copied from the Go module cache
(LICENSE kept) and patched. Until December 2026 it was `github.com/eycorsican/go-tun2socks@v1.16.11`. **The module path is part of
the `replace` line: when the official project moves the module again, git merges `go.mod` without a conflict, the line matches
nothing any more, and the build silently uses the unpatched module.** The root `go.mod` points the module here:

```
replace github.com/OutlineFoundation/go-tun2socks => ./third_party/go-tun2socks
```

Every patched spot in the code is marked `PATCH (N-1)`, `(N-2)` or `(N-3)`. To upgrade, copy the new upstream version
over this directory, re-apply the changes below, and run the tests listed at the end.

## Why: defect N-1

Android (OnePlus, arm64) crashed with `SIGBUS BUS_ADRALN` in `udp_input+860`: lwIP called
`pcb->recv` through a garbage pointer. It happened after several live re-applies (each one closes
the remote device and creates a new one) followed by a disconnect.

lwIP in this library is a process-wide singleton. `NewLWIPStack` creates one UDP listener pcb, and
the patched `udp_input` (`core/c/core/udp.c`) sends every datagram to the first pcb in `udp_pcbs`
and calls its `recv`. With `MEM_LIBC_MALLOC`/`MEMP_MEM_MALLOC` the pcb memory is plain libc memory.
v1.16.11 had these races (what v1.17.0 repaired: next section):

- `udpConn.WriteFrom` called `udp_sendto(conn.pcb, ...)` without `lwipMutex`, checking only the
  connection state. It runs on outline-sdk PacketRelay goroutines, concurrently with `input()` and
  `lwipStack.Close`. A late reply could use the listener pcb after `udp_remove` freed it, and
  `udp_sendto` can bind the pcb again, which puts the freed memory back at the head of `udp_pcbs`.
  The next `udp_input` then jumps through garbage.
- `lwipStack.Close` closed the UDP connections without `lwipMutex`, so a `udpConn` could be created
  by `input()` during `Close` and stay open after the pcb was freed.
- `input()` did not re-check, after taking `lwipMutex`, whether the stack had been closed while it
  waited for the lock.
- `lwipStack.Close` was not idempotent: a second call ran `udp_remove` on the freed pcb again.

Reproduction: `TestStackRestartUDPRace` (below) against the unpatched v1.16.11 crashed in all 5 runs on macOS arm64 (4 times with
`SIGBUS` in `_Cfunc_input` while another goroutine was in `_Cfunc_udp_sendto`, once killed by the OS), which matches the device crash.

## Still needed on v1.17.0 (24 December 2026)

v1.17.0 repairs a double free on the TCP side: `Close` runs once and does the whole teardown under `lwipMutex`, and the TCP state
checks happen under the lock. The UDP side is as in v1.16.11: `input.go`, `udp_conn.go`, `handler.go` and `output.go` are byte for
byte the same. The race test against the unpatched v1.17.0 (only its checks "a closed stack rejects input / WriteFrom" taken out, they
test the patch itself), with `-race`, macOS arm64:

| Run | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| Result | killed by the OS | SIGBUS | SIGBUS | SIGBUS | SIGBUS |

## Why: defect N-2

Found by reading (24 December 2026), in v1.16.11 and v1.17.0 alike. An upload runs and the server dies: the relay hangs in its write to the
server (no write deadline, no keep-alive), reads no more from the app, and the next segment waits in `tcpConn.Receive` with `lwipMutex` held.
`lwipStack.Close` asked for the same lock, so Disconnect hung until the system gave the socket up. `Close` now closes the read side of every
connection first, before it takes the lock (`PATCH (N-2)` in `core/lwip.go`). Test: `TestStackCloseWhileAnUploadIsStuck`.

## Why: defect N-3

Downloads stood still for up to 4 s, again and again. Two faults in `tcpConn.Write` (`core/tcp_conn.go`), proven on 31 December 2026.
**Both are upstream: v1.16.11 and v1.17.0 have them, they do not come from this fork.**

| Fault | What happened | Now |
|---|---|---|
| A lost wake-up | `Write` gave up `lwipMutex` and only then began to wait on a condition variable. An acknowledgement handled in between woke nobody. When it was the last one, `Write` stood until the poll of lwIP (3.5 to 4 s); when the connection ended in between, for good | A channel of one place keeps the sign (`sign`), and every change of the state gives one. The condition variable is gone; a plain mutex keeps a second `Write` out |
| Use after free | `Write` looked at the state before it took `lwipMutex`. A reset meanwhile frees the pcb, and `Write` went on with it | It looks under `lwipMutex` and keeps the lock until it has done with the pcb |

Measured with 10 MB through the whole app path (160 ms delay, a slow TUN of 150 µs a packet, five runs): 2.2 Mbit/s with 14 pauses before,
57 Mbit/s with none after. A test reaches the gap with `beforeWriteWait`, a package variable that is nil in the library: keep it when you
merge upstream, or the proof is gone. Tests: `core/lost_wakeup_test.go`, `TestWriteLooksAtTheStateUnderTheLock`.

## Changes

1. `core/lwip.go`
   - New package variable `liveUDPPCB`: the UDP listener pcb of the open stack. `NewLWIPStack`
     sets it, `Close` clears it. It is only read or written while `lwipMutex` is held.
   - New field `lwipStack.closed`, only read or written while `lwipMutex` is held.
   - `NewLWIPStack` creates the TCP/UDP listener pcbs while holding `lwipMutex`. Goroutines of the
     previous stack may still be inside lwIP.
   - `close` (the official one: once, whole teardown under `lwipMutex`) sets `closed` and clears `liveUDPPCB` as its first step under
     the lock. Our own idempotent `Close` of v1.16.11 is gone, the official one replaces it.
2. `core/input.go`: `input()` takes the stack. After locking `lwipMutex` it drops the packet and
   returns an error if the stack is closed.
3. `core/udp_conn.go`: `udpConn.WriteFrom` holds `lwipMutex` for the state check, the address
   conversion (`ipaddr_aton`), `pbuf_alloc_reference`, `udp_sendto` and `pbuf_free`. It returns an
   error if the connection is closed or `conn.pcb != liveUDPPCB`. It also handles a nil address
   and a failed `pbuf` allocation.
4. `core/handler.go`, `core/output.go`: `RegisterTCPConnHandler`, `RegisterUDPConnHandler` and
   `RegisterOutputFn` take `lwipMutex`. lwIP callbacks read these values while holding
   `lwipMutex`, and the outline-sdk registers new ones on every device restart.
5. `core/tcp_conn.go`: N-3: `writing` and `wakeUp` in place of `canWrite`, `Write` checks the state under `lwipMutex`, `sign` behind every
   change of the state (`checkState`, `CloseWrite`, `setLocalClosed`, `Err`, `release`). And `go vet`: two unreachable `return nil` lines are
   removed. (`core/errors.go` is repaired officially.)
6. `core/restart_test.go`, `core/close_blocked_test.go`, `core/lost_wakeup_test.go` and one test in `core/tcp_conn_test.go`: new
   regression tests, listed below.

## Deadlock audit (lwipMutex is not re-entrant)

These paths run while `lwipMutex` is held. None of them can reach `WriteFrom`, `Close`,
`NewLWIPStack`, `Register*` or `input()`, so the new lock sites cannot self-deadlock:

- `input()` → `udp_input` → `udpRecvFn` → `newUDPConn`, which only starts a goroutine for
  `handler.Connect`, then `udpConn.ReceiveTo` → `enqueueEarlyPacket`/`checkState`, which take only
  the per-connection mutex, then `UDPConnHandler.ReceiveTo`. In outline-sdk v0.1.1 that is
  `lwip2transport.udpRelayHandler.ReceiveTo` → `PacketSender.SendPacket`. Every sender the fork
  uses (`packetrelay` listener/timeout/delegate relays, `dnsintercept`, `dnstruncate`) only writes
  to a socket or a buffered channel, or starts a goroutine. Replies always arrive on a separate
  `ReceivePackets` goroutine (`runReceive`/`runDNSReceiver` → `HandlePacket` → `WriteFrom`). The
  legacy `udpHandler` (PacketProxy) works the same way, and the fork does not use it.
- `input()`/`udp_sendto`/TCP output → `output()` → `OutputFn` (outline-sdk
  `forwardOutgoingIPPacket`): channels only. It blocks until the device's reader takes the packet,
  or until the device's `done` channel is closed. outline-sdk closes `done` before it calls
  `stack.Close`, so a blocked output always ends. This matters more since v1.17.0: `close` aborts the TCP connections under the lock,
  and each abort sends a reset through the output function, which returns at once because `done` is closed. The reader writes to the TUN and never takes
  `lwipMutex`. Upstream TCP output already worked this way.
- `sys_check_timeouts` (timer goroutine) → TCP callbacks and output. These are upstream paths and
  this patch does not change them.
- `lwipStack.Close` → `udpConn.Close`: takes only the per-connection mutex and `udpConns.Delete`
  (allowed inside `sync.Map.Range`).
- `WriteFrom` itself → `checkState` (per-connection mutex), `ipaddr_aton`, `udp_sendto` →
  `output()` as above. `LWIP_NETIF_LOOPBACK` is 0, so `udp_sendto` never calls a `recv` callback
  synchronously.

Lock order is always `lwipMutex` → `udpConn.Mutex` (`WriteFrom`, `Close`, `udpRecvFn`). No path
takes `udpConn.Mutex` and then `lwipMutex`. `tcpConn.Abort` takes `lwipMutex`, so `close` uses the official `abortLocked`.
`tcpConn.Write` takes `tcpConn.writing`, then `lwipMutex`, then `tcpConn.Mutex` (N-3). It gives `lwipMutex` up before it waits and keeps
`writing`; no callback asks for `writing`, and `sign` takes no lock and never blocks.

Read again for v1.17.0 and outline-sdk v0.1.1 on 24 December 2026: `device.go`, `tcp.go` and `udp_relay.go` of `lwip2transport` differ from
v0.1.0-rc1 only in the import path; `packetrelay` lost `SetWriteIdleTimeout` (nobody here calls it). `tcpConn.Receive` writes
into a pipe under `lwipMutex`, so a handler that does not read holds the lock; the official code has always worked this way. `Close` no longer
waits for it (N-2, below). While the stack is open one stuck upload still stops all traffic of the stack: not repaired here.

When the version of outline-sdk changes, also compare `sdkModel` in `client/go/outline/vpn/device_lock_test.go` with
`lwip2transport/device.go`: the model copies by hand in which order the SDK (v0.1.1) configures and closes its device, and no test
notices when that changes. Then look whether `stackMu` in `client/go/outline/vpn/device.go` is still needed and still enough.

Rule for future callers: never call `UDPConn.WriteFrom` (or any locking function in this package)
from a `UDPConnHandler`/`TCPConnHandler` callback or from the output function. Those run under
`lwipMutex`.

## Tests

From the repository root (the `replace` makes the root module build this copy):

```
go vet github.com/OutlineFoundation/go-tun2socks/core
go test -race -count=1 -v github.com/OutlineFoundation/go-tun2socks/core
```

- `TestStackRestartUDPRace` opens and closes the stack 200 times, closing each one twice
  concurrently. Meanwhile two goroutines feed UDP packets with new source ports and four goroutines
  send replies on live and stale connections.
- `TestUDPWriteFromLiveStack` checks that a reply on a live connection still reaches the output
  function, and that `WriteFrom` fails after `Close`.
- `TestWriteKeepsAWakeUpThatComesBeforeItWaits`, `TestWriteEndsWhenTheConnectionEndsBeforeItWaits` and
  `TestTwoWritesEndWithTheConnection` put the event exactly into the gap of `Write` (N-3), so they need no luck.
- `TestWriteLooksAtTheStateUnderTheLock` ends the connection while `Write` waits for `lwipMutex` (N-3).
