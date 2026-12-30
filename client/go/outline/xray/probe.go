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

package xray

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"sync"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
)

// The answers of a probe, see ProbeResult.
const (
	probeTimeout     = "timeout"
	probeTLS         = "tls"
	probeUnreachable = "unreachable"
	probeCancelled   = "cancelled"
	probeNotRunning  = "not_running"
	probeInternal    = "internal"
)

// Fixed texts: an error of the core could hold an address.
var probeMessages = map[string]string{
	probeTimeout:     "no answer in time",
	probeTLS:         "the TLS handshake failed",
	probeUnreachable: "the connection was closed before an answer",
	probeCancelled:   "the check was cancelled",
	probeNotRunning:  "xray is not running",
	probeInternal:    "the check could not be made",
}

// How long the first address is asked alone.
const secondProbeAfter = time.Second

// Cloudflare and Google: the tunnel's own DNS hosts, which the app's privacy policy names, so nobody new
// hears from the app. Two, because a server that has lost only one of them must not end a healthy VPN.
// Both have a certificate for the address itself.
var probeTargets = [2]xnet.Destination{
	xnet.TCPDestination(xnet.ParseAddress("1.1.1.1"), 443),
	xnet.TCPDestination(xnet.ParseAddress("8.8.8.8"), 443),
}

// ProbeResult is the answer of ProbeRunning. Kind is empty when a server answered, else timeout, tls,
// unreachable, cancelled, not_running or internal. Message holds no address and no id.
type ProbeResult struct {
	Kind       string
	Message    string
	DurationMs int64
}

// ProbeRunning opens a TCP connection to 1.1.1.1:443 through the running core's own routing (not through
// the tunnel), finishes a TLS handshake and closes it. After 1 s without an answer, or at once when it
// failed, it asks 8.8.8.8:443 beside it: the first good handshake wins. When none is good within
// timeoutMs, Kind is that of the first address. A certificate that is only outside its dates is good too:
// then the date of the phone is wrong.
//
// Calls may overlap, none waits for another, for Start or for Stop.
func ProbeRunning(timeoutMs int) *ProbeResult {
	return probeRunning(timeoutMs, probeTargets, nil)
}

// CancelProbe ends every running ProbeRunning, with the Kind cancelled. Safe at any time.
func CancelProbe() {
	probes.cancelAll()
}

// probeRunning is ProbeRunning with the targets and the roots of a test. No roots = those of the system.
func probeRunning(timeoutMs int, targets [2]xnet.Destination, roots *x509.CertPool) *ProbeResult {
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()
	kind := probeNotRunning
	if server, remove := probes.add(cancel); server != nil {
		defer remove()
		kind = probe(ctx, server, targets, roots)
	}
	return &ProbeResult{Kind: kind, Message: probeMessages[kind], DurationMs: time.Since(started).Milliseconds()}
}

// probe asks both targets through server and returns the Kind. ctx holds the limit; cancelling it means
// "cancelled". The caller also cancels ctx when probe has returned: that ends the slower attempt.
func probe(ctx context.Context, server *core.Instance, targets [2]xnet.Destination, roots *x509.CertPool) string {
	type answer struct {
		target int
		kind   string
	}
	answers := make(chan answer, len(targets)) // room for both, so none waits for a reader that has left
	started := 0
	startNext := func() {
		if started < len(targets) && ctx.Err() == nil {
			target := started
			started++
			go func() { answers <- answer{target, handshake(ctx, server, targets[target], roots)} }()
		}
	}
	second := time.NewTimer(secondProbeAfter)
	defer second.Stop()

	firstKind := probeTimeout // when the limit is over before anything started
	startNext()
	for finished := 0; finished < started; {
		select {
		case <-second.C:
			startNext()
		case a := <-answers:
			finished++
			if a.kind == "" {
				return ""
			}
			if a.target == 0 {
				firstKind = a.kind
			}
			startNext()
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return probeCancelled // also when the first address had failed before
	}
	return firstKind
}

// handshake makes one TLS handshake with target through server. The core's connection ignores deadlines,
// so only ctx ends it.
func handshake(ctx context.Context, server *core.Instance, target xnet.Destination, roots *x509.CertPool) string {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // ends the core's side too
	conn, err := core.Dial(ctx, server, target)
	if err != nil {
		return probeInternal // the core has no dispatcher; a failed dial shows in the handshake
	}
	defer conn.Close()
	name := target.Address.String()
	err = tls.Client(conn, &tls.Config{ServerName: name, RootCAs: roots}).HandshakeContext(ctx)
	switch {
	case err == nil, onlyOutsideItsDates(err, name, roots):
		return ""
	// The end of ctx closes the connection, so ask it before the error.
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return probeTimeout
	case ctx.Err() != nil:
		return probeCancelled
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.ErrClosedPipe):
		return probeUnreachable
	default:
		return probeTLS
	}
}

// onlyOutsideItsDates says whether the certificate is good but for its dates. Then the date of the phone is
// wrong, and the server has answered: without this a healthy VPN would count as dead on such a phone.
func onlyOutsideItsDates(err error, name string, roots *x509.CertPool) bool {
	var invalid x509.CertificateInvalidError
	var refused *tls.CertificateVerificationError
	if !errors.As(err, &invalid) || invalid.Reason != x509.Expired || !errors.As(err, &refused) {
		return false
	}
	// The dates are checked before the name and the root, so ask again for a moment inside them.
	leaf := refused.UnverifiedCertificates[0]
	options := x509.VerifyOptions{
		DNSName:       name,
		Roots:         roots,
		Intermediates: x509.NewCertPool(),
		CurrentTime:   leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2),
	}
	for _, c := range refused.UnverifiedCertificates[1:] {
		options.Intermediates.AddCert(c)
	}
	_, err = leaf.Verify(options)
	return err == nil
}

// probes knows the running core and the running probes. It has a lock of its own, because mu is held
// during a whole Start.
var probes probeRegistry

type probeRegistry struct {
	mu      sync.Mutex
	core    *core.Instance // nil = not running
	lastID  uint64
	cancels map[uint64]context.CancelFunc
}

func (r *probeRegistry) setCore(server *core.Instance) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.core = server
}

// stop ends the running probes and lets no new one in until setCore.
func (r *probeRegistry) stop() {
	r.setCore(nil)
	r.cancelAll()
}

func (r *probeRegistry) cancelAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, cancel := range r.cancels {
		cancel()
	}
}

// add enters a probe and returns the core to ask, nil when none runs.
func (r *probeRegistry) add(cancel context.CancelFunc) (server *core.Instance, remove func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.core == nil || !r.core.IsRunning() {
		return nil, nil
	}
	if r.cancels == nil {
		r.cancels = make(map[uint64]context.CancelFunc)
	}
	r.lastID++
	id := r.lastID
	r.cancels[id] = cancel
	return r.core, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.cancels, id)
	}
}
