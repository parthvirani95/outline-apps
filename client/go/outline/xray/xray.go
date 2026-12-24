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
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"

	"github.com/xtls/libxray/memory"
	"github.com/xtls/xray-core/common/platform"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/stats"
	"localhost/client/go/outline/platerrors"
)

// The outbound tag the backend writes into every outbound; the counters are named after it.
const proxyTag = "proxy"

var (
	mu       sync.Mutex
	instance *core.Instance // nil = stopped
)

// StatsResult holds the bytes the proxy outbound has moved since Start.
type StatsResult struct {
	Uplink, Downlink int64
	Running          bool
}

// Start runs the core with a complete client config (JSON) on the tunnel handle tunFd and returns
// when the core is running. The core reads a duplicate: tunFd stays open and stays the caller's.
// A second Start without Stop is an error.
func Start(configJSON string, tunFd int) *platerrors.PlatformError {
	if tunFd < 0 {
		return platerrors.NewPlatformError(platerrors.InternalError, "invalid tunnel handle")
	}
	mu.Lock()
	defer mu.Unlock()
	// The core looks for the handle in the environment, only while its tun inbound starts.
	if err := os.Setenv(platform.TunFdKey, strconv.Itoa(tunFd)); err != nil {
		return platerrors.ToPlatformError(err)
	}
	defer os.Unsetenv(platform.TunFdKey)
	return startError(startCore(configJSON))
}

// startCore starts the core without a tunnel handle of its own. The caller holds mu.
func startCore(configJSON string) error {
	if instance != nil {
		return errors.New("xray is already running")
	}
	registerProtectHook()
	memory.InitForceFree() // limits the Go heap on iOS, nothing elsewhere
	server, err := newInstance(configJSON)
	if err != nil {
		return &configError{err}
	}
	if err := server.Start(); err != nil {
		server.Close()
		return err
	}
	instance = server
	debug.FreeOSMemory()
	return nil
}

// Stop ends the core. Safe to call when it is not running.
func Stop() *platerrors.PlatformError {
	mu.Lock()
	defer mu.Unlock()
	if instance == nil {
		return nil
	}
	err := instance.Close()
	instance = nil
	return platerrors.ToPlatformError(err)
}

// Stats returns the bytes since Start, zeros when the core is not running or counts nothing.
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

// NetworkChanged will drop connections of the old network. The core has no call for it yet.
func NetworkChanged() {}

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
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ofConfig):
		return platerrors.NewPlatformError(platerrors.InvalidConfig, "xray refused the config")
	default:
		return platerrors.NewPlatformError(platerrors.SetupTrafficHandlerFailed, "xray did not start")
	}
}
