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

// Package xray runs Xray-core inside the Outline library, so that one Go runtime holds both engines.
//
// The core works on the tunnel handle of the VPN service. It opens no listening port of its own: a
// config that asks for one is the caller's mistake, this package does not read configs.
//
// gomobile exports the functions as xray.Xray in Java and with the prefix Xray in Objective-C.
package xray

import (
	"errors"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/xtls/libxray/memory"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"localhost/client/go/outline/platerrors"
)

// The outbound tag the backend writes into every outbound; the counters are named after it.
const proxyTag = "proxy"

// How long Start and Stop wait for the end of a run.
const closeLimit = 3 * time.Second

var (
	mu       sync.Mutex
	instance *core.Instance // nil = stopped
	ending   *closing       // the last run that was told to end, nil = none
)

// StatsResult holds the bytes the proxy outbound has moved since Start.
type StatsResult struct {
	Uplink, Downlink int64
	Running          bool
}

// Start runs the core with a complete client config (JSON) on the tunnel handle tunFd and returns
// when the core is running. The core reads a duplicate: tunFd stays open and stays the caller's.
// A second Start without Stop is an error, and so is one while the last run cannot end: two runs would
// take each other's packets.
func Start(configJSON string, tunFd int) *platerrors.PlatformError {
	if tunFd < 0 {
		return startError(errBadHandle)
	}
	mu.Lock()
	defer mu.Unlock()
	if err := checkStopped(); err != nil {
		return startError(err)
	}
	if err := lendTunnel(tunFd); err != nil {
		return startError(err)
	}
	defer takeTunnelBack()
	return startError(startCore(configJSON))
}

// checkStopped says why no new run may start now. The caller holds mu.
func checkStopped() error {
	if instance != nil {
		return errors.New("xray is already running")
	}
	return ending.wait()
}

// startCore starts the core without a tunnel handle of its own. The caller holds mu.
func startCore(configJSON string) error {
	if err := checkStopped(); err != nil {
		return err
	}
	registerProtectHook()
	memory.InitForceFree() // limits the Go heap on iOS, nothing elsewhere
	server, err := newInstance(configJSON)
	if err != nil {
		return &configError{err}
	}
	if err := server.Start(); err != nil {
		// Its tunnel reader may be running already.
		ending = closeCore(server)
		_ = ending.wait()
		return err
	}
	instance = server
	probes.setCore(server)
	debug.FreeOSMemory()
	return nil
}

// Stop ends the running probes and the core, and returns when the core no longer reads the tunnel
// handle. If that takes too long it returns an error, and Start is refused until the old run has ended.
// Safe to call when the core is not running.
// It waits for a running Start first, so none of Start, Stop and Stats belongs on the main thread.
func Stop() *platerrors.PlatformError {
	mu.Lock()
	server := instance
	if server != nil {
		instance = nil
		probes.stop()
		ending = closeCore(server)
	}
	last := ending
	mu.Unlock()

	if err := last.wait(); err != nil {
		return platerrors.NewPlatformError(platerrors.InternalError, "xray did not stop in time")
	}
	if server != nil && last.err != nil {
		// The core's own text could hold an address.
		return platerrors.NewPlatformError(platerrors.InternalError, "xray did not stop cleanly")
	}
	return nil
}

// closing is a run on its way to the end.
type closing struct {
	done chan struct{} // closed when the run has ended
	err  error         // to be read after done
}

// closeCore ends a run in the background, so that a stuck one cannot hold its caller for ever.
// The core's Close waits until a running read of the tunnel has left it. It leaves the connections to the
// servers open: one that is stuck in a write would stay for minutes, so they are ended here.
// A dial that was on its way can still finish after that. It cannot take packets of the tunnel, and the next
// Stop or NetworkChanged ends it.
func closeCore(server *core.Instance) *closing {
	c := &closing{done: make(chan struct{})}
	go func() {
		defer close(c.done)
		defer dialed.endAll() // after Close, when the tunnel brings no new ones, and before the next Start
		c.err = server.Close()
	}()
	return c
}

// wait gives a run closeLimit to end. An error means that it still goes on.
func (c *closing) wait() error {
	if c == nil {
		return nil
	}
	timer := time.NewTimer(closeLimit)
	defer timer.Stop()
	select {
	case <-c.done:
		return nil
	case <-timer.C:
		return errors.New("the last run has not ended")
	}
}

// Stats returns the bytes since Start, zeros when the core is not running or counts nothing.
// It waits while a Start runs: do not call it from a thread that must not wait.
func Stats() *StatsResult {
	mu.Lock()
	defer mu.Unlock()
	if instance == nil {
		return &StatsResult{}
	}
	result := &StatsResult{Running: instance.IsRunning()}
	if manager, ok := instance.GetFeature(stats.ManagerType()).(stats.Manager); ok {
		result.Uplink = counter(manager, "uplink")
		result.Downlink = counter(manager, "downlink")
	}
	return result
}

func counter(manager stats.Manager, direction string) int64 {
	if c := manager.GetCounter("outbound>>>" + proxyTag + ">>>traffic>>>" + direction); c != nil {
		return c.Value()
	}
	return 0
}

// Version returns the version of the compiled core, for example "26.11.9".
func Version() string {
	return core.Version()
}

// Test reads a config and builds everything it names, without starting it.
func Test(configJSON string) *platerrors.PlatformError {
	server, err := newInstance(configJSON)
	if err != nil {
		return startError(&configError{err})
	}
	server.Close()
	return nil
}

// NetworkChanged ends the TCP connections of the core, because they hang on the old network. The core
// sees them fail and dials again on the new one. It returns at once, leaves the tunnel handle alone and is
// safe at any time, also during Start and after Stop.
//
// UDP is left alone: these sockets are not connected, so the system picks the way for each packet, and a
// shutdown of such a socket can make its reader spin.
func NetworkChanged() {
	dialed.endAll()
}

func newInstance(configJSON string) (*core.Instance, error) {
	config, err := core.LoadConfig("json", strings.NewReader(configJSON))
	if err != nil {
		return nil, err
	}
	return core.New(config)
}

// configError marks an error of the config, in contrast to one of the start.
type configError struct{ error }

// startError hides the text of the core: it can quote the config, which holds the user's id.
func startError(err error) *platerrors.PlatformError {
	var ofConfig *configError
	var ours platerrors.PlatformError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ofConfig):
		return platerrors.NewPlatformError(platerrors.InvalidConfig, "xray refused the config")
	case errors.As(err, &ours):
		return &ours
	default:
		return platerrors.NewPlatformError(platerrors.SetupTrafficHandlerFailed, "xray did not start")
	}
}
