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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
)

// certificate makes a self-signed one for the test server and the two real addresses, and its root pool.
func certificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	return certificateFrom(t, time.Now().Add(-time.Hour))
}

// certificateFrom makes one that is good for two hours from begin on.
func certificateFrom(t *testing.T, begin time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "probe test"},
		NotBefore:             begin,
		NotAfter:              begin.Add(2 * time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv4(1, 1, 1, 1), net.IPv4(9, 9, 9, 9)},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// target is a local server; calls counts its connections.
type target struct {
	xnet.Destination
	calls *atomic.Int32
}

func serve(t *testing.T, handle func(net.Conn)) target {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	calls := new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			calls.Add(1)
			go func() {
				defer conn.Close()
				handle(conn)
			}()
		}
	}()
	port := xnet.Port(listener.Addr().(*net.TCPAddr).Port)
	return target{xnet.TCPDestination(xnet.LocalHostIP, port), calls}
}

func good(t *testing.T, cert tls.Certificate) target {
	return serve(t, func(conn net.Conn) {
		server := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}})
		if server.Handshake() == nil {
			waitForEnd(conn)
		}
	})
}

// silent takes connections and says nothing.
func silent(t *testing.T) target { return serve(t, waitForEnd) }

// refusing ends every connection at once. A closed port would not do for "at once": the direct outbound
// of the tests dials it several times before it gives up.
func refusing(t *testing.T) target { return serve(t, func(net.Conn) {}) }

func notTLS(t *testing.T) target {
	return serve(t, func(conn net.Conn) {
		conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
		waitForEnd(conn)
	})
}

func closedPort(t *testing.T) target {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return target{Destination: xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(listener.Addr().(*net.TCPAddr).Port))}
}

func waitForEnd(conn net.Conn) {
	b := make([]byte, 512)
	for {
		if _, err := conn.Read(b); err != nil {
			return
		}
	}
}

func pair(first, second target) [2]xnet.Destination {
	return [2]xnet.Destination{first.Destination, second.Destination}
}

func TestProbeKinds(t *testing.T) {
	startDirect(t)
	cert, roots := certificate(t)
	unknownCert, _ := certificate(t)
	const limit = 3000
	for _, c := range []struct {
		name          string
		first, second target
		limitMs       int
		kind          string
		atLeast, most time.Duration
	}{
		{"answers", good(t, cert), refusing(t), limit, "", 0, 900 * time.Millisecond},
		{"first silent", silent(t), good(t, cert), limit, "", secondProbeAfter, 2 * time.Second},
		{"first refusing", refusing(t), good(t, cert), limit, "", 0, 900 * time.Millisecond},
		{"both silent", silent(t), silent(t), 1500, "timeout", 1500 * time.Millisecond, 2200 * time.Millisecond},
		{"limit before the second", silent(t), good(t, cert), 300, "timeout", 300 * time.Millisecond, 900 * time.Millisecond},
		{"both refusing", refusing(t), refusing(t), limit, "unreachable", 0, 900 * time.Millisecond},
		{"both ports closed", closedPort(t), closedPort(t), 10000, "unreachable", 0, 9 * time.Second},
		{"unknown certificate", good(t, unknownCert), refusing(t), limit, "tls", 0, 900 * time.Millisecond},
		{"not TLS", notTLS(t), refusing(t), limit, "tls", 0, 900 * time.Millisecond},
		{"the first one's kind", refusing(t), good(t, unknownCert), limit, "unreachable", 0, 900 * time.Millisecond},
		{"second silent", refusing(t), silent(t), 700, "unreachable", 700 * time.Millisecond, 1400 * time.Millisecond},
	} {
		t.Run(c.name, func(t *testing.T) {
			begin := time.Now()
			result := probeRunning(c.limitMs, pair(c.first, c.second), roots)
			took := time.Since(begin)
			if result.Kind != c.kind {
				t.Fatalf("Kind = %q, want %q", result.Kind, c.kind)
			}
			if took < c.atLeast || took > c.most {
				t.Fatalf("took %v, want %v to %v", took, c.atLeast, c.most)
			}
			if d := time.Duration(result.DurationMs) * time.Millisecond; d > took || d < took-100*time.Millisecond {
				t.Fatalf("DurationMs = %d, it took %v", result.DurationMs, took)
			}
			if (result.Message == "") != (c.kind == "") || strings.ContainsAny(result.Message, "0123456789") {
				t.Fatalf("Message = %q", result.Message)
			}
		})
	}
}

func TestProbeOnAPhoneWithAWrongDate(t *testing.T) {
	startDirect(t)
	_, otherRoots := certificate(t)
	for name, begin := range map[string]time.Time{
		"the phone is ahead":  time.Now().AddDate(-1, 0, 0),
		"the phone is behind": time.Now().AddDate(1, 0, 0),
	} {
		cert, roots := certificateFrom(t, begin)
		if r := probeRunning(3000, pair(good(t, cert), refusing(t)), roots); r.Kind != "" {
			t.Errorf("%s: Kind = %q, but the server has answered", name, r.Kind)
		}
		if r := probeRunning(3000, pair(good(t, cert), refusing(t)), otherRoots); r.Kind != "tls" {
			t.Errorf("%s, a certificate nobody knows: Kind = %q", name, r.Kind)
		}
	}
	// Known and outside its dates, but for another address.
	cert, roots := certificateFrom(t, time.Now().AddDate(-1, 0, 0))
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	err := &tls.CertificateVerificationError{
		UnverifiedCertificates: []*x509.Certificate{leaf},
		Err:                    x509.CertificateInvalidError{Cert: leaf, Reason: x509.Expired},
	}
	if !onlyOutsideItsDates(err, "1.1.1.1", roots) || onlyOutsideItsDates(err, "192.0.2.1", roots) {
		t.Error("the name must still be checked")
	}
}

func TestProbeWithoutCore(t *testing.T) {
	Stop()
	if r := ProbeRunning(1000); r.Kind != "not_running" || r.Message == "" {
		t.Fatalf("before a start: %+v", r)
	}
	startDirect(t)
	Stop()
	if r := ProbeRunning(1000); r.Kind != "not_running" {
		t.Fatalf("after Stop: %+v", r)
	}
	CancelProbe() // nothing to cancel
}

func TestProbeWhenTheCoreStoppedByItself(t *testing.T) {
	startDirect(t)
	if err := instance.Close(); err != nil { // nobody called Stop
		t.Fatal(err)
	}
	quiet := silent(t) // not the real targets: a red test must not leave this computer either
	if r := probeRunning(1000, pair(quiet, quiet), nil); r.Kind != "not_running" {
		t.Fatalf("%+v, want not_running", r)
	}
	if Stats().Running {
		t.Fatal("Stats says that it runs")
	}
}

// The real targets, led to servers of the test by the core's routing. Everything else is blocked, so
// nothing can leave this computer. It also shows that a probe follows the routing.
func TestProbeRunningAsksTheTwoDNSHosts(t *testing.T) {
	cert, roots := certificate(t)
	one, eight := good(t, cert), good(t, cert)
	config := fmt.Sprintf(`{
		"log": {"access": "none", "error": "none", "loglevel": "none"},
		"outbounds": [
			{"tag": "block", "protocol": "blackhole"},
			{"tag": "one", "protocol": "freedom", "settings": {"redirect": "127.0.0.1:%d"}},
			{"tag": "eight", "protocol": "freedom", "settings": {"redirect": "127.0.0.1:%d"}}
		],
		"routing": {"rules": [
			{"type": "field", "ip": ["1.1.1.1/32"], "port": "443", "outboundTag": "one"},
			{"type": "field", "ip": ["8.8.8.8/32"], "port": "443", "outboundTag": "eight"}
		]}
	}`, one.Port, eight.Port)
	mu.Lock()
	err := startCore(config)
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Stop() })

	// The system does not know the certificate, so both are asked and both refused.
	if r := ProbeRunning(5000); r.Kind != "tls" {
		t.Fatalf("Kind = %q, want tls", r.Kind)
	}
	if one.calls.Load() != 1 || eight.calls.Load() != 1 {
		t.Fatalf("connections: %d and %d, want 1 and 1", one.calls.Load(), eight.calls.Load())
	}
	if r := probeRunning(5000, probeTargets, roots); r.Kind != "" {
		t.Fatalf("Kind = %q with the right root", r.Kind)
	}
	// The same good server, by an address that the routing blocks.
	if r := probeRunning(5000, pair(one, eight), roots); r.Kind != "unreachable" {
		t.Fatalf("Kind = %q for a blocked target", r.Kind)
	}
}

// start runs a probe in the background and waits until it has reached its target.
func startProbe(t *testing.T, waitFor target, targets [2]xnet.Destination) <-chan *ProbeResult {
	t.Helper()
	before := waitFor.calls.Load()
	result := make(chan *ProbeResult, 1)
	go func() { result <- probeRunning(20000, targets, nil) }()
	for end := time.Now().Add(5 * time.Second); waitFor.calls.Load() == before; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the probe did not reach its target")
		}
	}
	return result
}

func requireCancelled(t *testing.T, result <-chan *ProbeResult) {
	t.Helper()
	select {
	case r := <-result:
		if r.Kind != "cancelled" || r.Message == "" {
			t.Fatalf("%+v, want cancelled", r)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("still running after 200 ms")
	}
}

func TestProbeEndsAtOnce(t *testing.T) {
	quiet, closing := silent(t), refusing(t)
	for name, end := range map[string]func(){"CancelProbe": CancelProbe, "Stop": func() { Stop() }} {
		t.Run(name, func(t *testing.T) {
			startDirect(t)
			first := startProbe(t, quiet, pair(quiet, quiet))
			second := startProbe(t, quiet, pair(closing, quiet)) // its first address has failed already
			go end()
			requireCancelled(t, first)
			requireCancelled(t, second)
		})
	}
}

func TestProbesOverlap(t *testing.T) {
	startDirect(t)
	cert, roots := certificate(t)
	quiet, answering := silent(t), good(t, cert)
	first := startProbe(t, quiet, pair(quiet, quiet))
	begin := time.Now()
	if r := probeRunning(5000, pair(answering, quiet), roots); r.Kind != "" {
		t.Fatalf("Kind = %q beside a waiting probe", r.Kind)
	}
	if took := time.Since(begin); took > 900*time.Millisecond {
		t.Fatalf("the second probe took %v beside a waiting one", took)
	}
	// Start holds mu for its whole time; a probe must not wait for it.
	mu.Lock()
	third := make(chan *ProbeResult, 1)
	go func() { third <- probeRunning(5000, pair(answering, quiet), roots) }()
	select {
	case r := <-third:
		if r.Kind != "" {
			t.Errorf("Kind = %q while mu is held", r.Kind)
		}
	case <-time.After(900 * time.Millisecond):
		t.Error("the probe waits for mu")
	}
	mu.Unlock()

	fourth := startProbe(t, quiet, pair(quiet, quiet))
	CancelProbe()
	requireCancelled(t, first)
	requireCancelled(t, fourth)
}

func TestProbesLeaveNoGoroutines(t *testing.T) {
	startDirect(t)
	cert, roots := certificate(t)
	quiet, answering := silent(t), good(t, cert)
	probeRunning(1000, pair(answering, quiet), roots) // starts what lives as long as the process
	before := settledGoroutines()
	for i := 0; i < 10; i++ {
		if r := probeRunning(50, pair(quiet, quiet), roots); r.Kind != "timeout" {
			t.Fatalf("Kind = %q", r.Kind)
		}
		if r := probeRunning(3000, pair(answering, quiet), roots); r.Kind != "" {
			t.Fatalf("Kind = %q", r.Kind)
		}
	}
	if after := settledGoroutines(); after > before+3 {
		t.Fatalf("goroutines grew from %d to %d", before, after)
	}
	probes.mu.Lock()
	defer probes.mu.Unlock()
	if len(probes.cancels) != 0 {
		t.Fatalf("%d probes are still registered", len(probes.cancels))
	}
}
