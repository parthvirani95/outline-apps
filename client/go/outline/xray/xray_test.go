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
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	"localhost/client/go/outline"
)

// The oldest core that can read the backend's outbound (REALITY public key as "password").
var serverPin = [3]int{26, 10, 21}

const directConfig = `{
	"log": {"access": "none", "error": "none", "loglevel": "none"},
	"outbounds": [{"tag": "proxy", "protocol": "freedom"}],
	"policy": {"system": {"statsOutboundUplink": true, "statsOutboundDownlink": true}},
	"stats": {}
}`

// The client config of plan I-038 section 4.5, with a place for the backend's outbound.
const clientFrame = `{
	"log": {"access": "none", "error": "none", "loglevel": "none", "dnsLog": false},
	"dns": {
		"tag": "dns-internal",
		"queryStrategy": "UseIPv4",
		"servers": ["https://1.1.1.1/dns-query", "https://9.9.9.9/dns-query"]
	},
	"inbounds": [{"tag": "tun-in", "protocol": "tun", "settings": {"MTU": 1500}}],
	"outbounds": [
		OUTBOUND,
		{"tag": "dns-out", "protocol": "dns", "settings": {"nonIPQuery": "reject"}},
		{"tag": "block", "protocol": "blackhole"}
	],
	"routing": {
		"domainStrategy": "AsIs",
		"rules": [
			{"type": "field", "inboundTag": ["tun-in"], "ip": ["169.254.113.53/32"], "port": "53", "outboundTag": "dns-out"},
			{"type": "field", "ip": ["::/0"], "outboundTag": "block"},
			{"type": "field", "inboundTag": ["dns-internal"], "outboundTag": "proxy"},
			{"type": "field", "network": "tcp,udp", "outboundTag": "proxy"}
		]
	},
	"policy": {"system": {"statsOutboundUplink": true, "statsOutboundDownlink": true}},
	"stats": {}
}`

var profiles = []string{
	"vless_reality_vision", "vless_reality_xhttp", "vless_xhttp_tls_cdn", "trojan_tls", "ss2022", "hysteria2",
}

func outbound(t *testing.T, profile string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", profile+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func startDirect(t *testing.T) {
	t.Helper()
	mu.Lock()
	err := startCore(directConfig)
	mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Stop() })
}

func TestVersionAtLeastServerPin(t *testing.T) {
	parts := strings.Split(Version(), ".")
	if len(parts) != 3 {
		t.Fatalf("Version() = %q", Version())
	}
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			t.Fatalf("Version() = %q", Version())
		}
		if n > serverPin[i] {
			return
		}
		if n < serverPin[i] {
			t.Fatalf("Version() = %q, the server needs %v", Version(), serverPin)
		}
	}
}

// build.sh gives the core_version of the app's XRAY_PIN.json, so the pin cannot name another core than ours.
func TestVersionMatchesPin(t *testing.T) {
	want := os.Getenv("UVPN_XRAY_CORE_VERSION")
	if want == "" {
		t.Skip("UVPN_XRAY_CORE_VERSION is not set")
	}
	if Version() != want {
		t.Fatalf("Version() = %q, the pin says %q", Version(), want)
	}
}

// build.sh looks for testdata/<profile>.json for every profile of the pin.
func TestOneTestdataFilePerProfile(t *testing.T) {
	files, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	var got, want []string
	for _, file := range files {
		got = append(got, file.Name())
	}
	for _, profile := range profiles {
		want = append(want, profile+".json")
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("testdata holds %v, want %v", got, want)
	}
}

func TestConfigParsesEveryProfile(t *testing.T) {
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			if _, err := newInstance(`{"outbounds": [` + outbound(t, profile) + `]}`); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestAcceptsClientFrame(t *testing.T) {
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			config := strings.Replace(clientFrame, "OUTBOUND", outbound(t, profile), 1)
			if !json.Valid([]byte(config)) {
				t.Fatal("the test's own config is not JSON")
			}
			if _, err := newInstance(config); err != nil {
				t.Fatal(err)
			}
			if err := Test(config); err != nil {
				t.Fatal(err)
			}
			wrong := strings.Replace(config, `"nonIPQuery": "reject"`, `"nonIPQuery": "no-such-value"`, 1)
			if wrong == config {
				t.Fatal("the value to break is not in the frame")
			}
			if Test(wrong) == nil {
				t.Fatal("an unknown nonIPQuery was accepted")
			}
		})
	}
}

// The config the app builds (XrayClientConfig.java) names its tun, because Android refuses one without a name.
// No packet is sent, so nothing is dialed.
func TestStartsTheAppsConfig(t *testing.T) {
	tun := newTunnel(t)
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			config := strings.Replace(clientFrame, "OUTBOUND", outbound(t, profile), 1)
			named := strings.Replace(config, `"settings": {"MTU": 1500}`, `"settings": {"name": "xray0", "MTU": 1500}`, 1)
			if named == config {
				t.Fatal("the tun settings are not in the frame")
			}
			if err := Test(named); err != nil {
				t.Fatal(err)
			}
			if err := Start(named, tun.own); err != nil {
				t.Fatal(err)
			}
			running := Stats().Running
			if err := Stop(); err != nil {
				t.Fatal(err)
			}
			if !running {
				t.Fatal("not running after Start")
			}
		})
	}
}

func TestRejectsBrokenConfig(t *testing.T) {
	for name, config := range map[string]string{
		"not json":         `{"outbounds": [`,
		"unknown protocol": `{"outbounds": [{"protocol": "no-such-protocol"}]}`,
	} {
		if Test(config) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestErrorsNeverQuoteTheConfig(t *testing.T) {
	const secret = "hidden-value-1234"
	err := Test(`{"outbounds": [{"protocol": "` + secret + `"}]}`)
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v", err)
	}
}

func TestStartStopRepeats(t *testing.T) {
	startDirect(t) // the first run starts goroutines that live as long as the process
	Stop()
	before := settledGoroutines()
	for i := 0; i < 20; i++ {
		mu.Lock()
		err := startCore(directConfig)
		mu.Unlock()
		if err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
		if err := Stop(); err != nil {
			t.Fatalf("stop %d: %v", i, err)
		}
	}
	if after := settledGoroutines(); after > before+5 {
		t.Fatalf("goroutines grew from %d to %d", before, after)
	}
}

func settledGoroutines() int {
	n := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		time.Sleep(50 * time.Millisecond)
		if now := runtime.NumGoroutine(); now < n {
			n, i = now, 0
		}
	}
	return n
}

func TestSecondStartIsRefused(t *testing.T) {
	startDirect(t)
	if Start(directConfig, 0) == nil {
		t.Fatal("a second start was accepted")
	}
	if !Stats().Running {
		t.Fatal("the refused start stopped the first run")
	}
}

func TestStopTwiceIsSafe(t *testing.T) {
	startDirect(t)
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if err := Stop(); err != nil {
		t.Fatal(err)
	}
	if s := Stats(); s.Running || s.Uplink != 0 || s.Downlink != 0 {
		t.Fatalf("stats after stop: %+v", s)
	}
}

func TestStartRefusesNegativeHandle(t *testing.T) {
	if Start(directConfig, -1) == nil {
		Stop()
		t.Fatal("accepted")
	}
	if Stats().Running {
		t.Fatal("running")
	}
}

type recordingProtector struct {
	mu  sync.Mutex
	fds []int32
}

func (p *recordingProtector) Protect(fd int32) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fds = append(p.fds, fd)
	return true
}

func (p *recordingProtector) seen() []int32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]int32(nil), p.fds...)
}

type refusingProtector struct{}

func (refusingProtector) Protect(int32) bool { return false }

// echo starts a local TCP or UDP server that sends back what it gets.
func echo(t *testing.T, network string) xnet.Destination {
	t.Helper()
	if network == "udp" {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		go func() {
			b := make([]byte, 1500)
			for {
				n, from, err := conn.ReadFrom(b)
				if err != nil {
					return
				}
				conn.WriteTo(b[:n], from)
			}
		}()
		return xnet.UDPDestination(xnet.LocalHostIP, xnet.Port(conn.LocalAddr().(*net.UDPAddr).Port))
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return xnet.TCPDestination(xnet.LocalHostIP, xnet.Port(listener.Addr().(*net.TCPAddr).Port))
}

// roundTrip sends text through the core's proxy outbound and reports whether it came back.
func roundTrip(t *testing.T, to xnet.Destination, text string) bool {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := core.Dial(ctx, instance, to)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte(text)); err != nil {
		return false
	}
	got := make([]byte, len(text))
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(conn, got)
		done <- err
	}()
	select {
	case err := <-done:
		return err == nil && string(got) == text
	case <-time.After(2 * time.Second):
		return false
	}
}

func TestProtectHookCalled(t *testing.T) {
	t.Cleanup(func() { outline.SetSocketProtector(nil) })
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			target := echo(t, network)
			protector := &recordingProtector{}
			outline.SetSocketProtector(protector)
			startDirect(t)

			if !roundTrip(t, target, "hello") {
				t.Fatal("no answer through the core")
			}
			fds := protector.seen()
			if len(fds) == 0 {
				t.Fatal("the protector was not called")
			}
			for _, fd := range fds {
				if fd <= 2 {
					t.Fatalf("not a socket handle: %d", fd)
				}
			}

			outline.SetSocketProtector(refusingProtector{})
			if roundTrip(t, target, "hello") {
				t.Fatal("a socket that could not be protected was used")
			}
		})
	}
}

func TestStatsCount(t *testing.T) {
	target := echo(t, "tcp")
	startDirect(t)
	if s := Stats(); s.Uplink != 0 || s.Downlink != 0 || !s.Running {
		t.Fatalf("stats at the start: %+v", s)
	}
	if !roundTrip(t, target, "hello") {
		t.Fatal("no answer through the core")
	}
	if s := Stats(); s.Uplink < 5 || s.Downlink < 5 {
		t.Fatalf("stats after 5 bytes each way: %+v", s)
	}
}
