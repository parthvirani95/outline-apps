// Copyright 2024 The Outline Authors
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

package vpn

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"localhost/client/go/outline/connectivity"
	"localhost/client/go/outline/internal/redact"
	perrs "localhost/client/go/outline/platerrors"
	"golang.getoutline.org/sdk/network"
	"golang.getoutline.org/sdk/network/lwip2transport"
	"golang.getoutline.org/sdk/network/packetrelay"
	"golang.getoutline.org/sdk/transport"
)

// RemoteDevice is an IO device that connects to a remote Outline server.
type RemoteDevice struct {
	io.ReadWriteCloser

	sd transport.StreamDialer
	pr packetrelay.PacketRelay

	// health check fields
	tcpMu        sync.Mutex
	tcpCheckDone sync.WaitGroup
	tcpErr       error
	// cancelCheck ends a running health check, so that Close also frees who waits in GetHealthStatus.
	cancelCheck context.CancelFunc

	// stackNumber says which lwIP stack of this process is the one of this device, see stackCount.
	stackNumber uint64
}

// stackMu lets one at a time configure the lwIP stack or close it.
//
// The stack and its connections belong to the process, not to a device, and the SDK locks only ConfigureDeviceWithRelay.
// So a late Close of an old device beside the start of the next one could cut the connections of the new stack, or
// close the channel of the old one twice, which is a panic.
//
// Held for: a whole configure (which closes a device that is still open) or the Close of a lwIP device. Nothing in there
// dials, waits for a server or calls Java or Swift: the health check, the TUN, the relay goroutines and the client
// session stay outside. Whoever holds it can wait for one thing only, the lwipMutex of go-tun2socks. The order is stackMu,
// then the instMu of the SDK, then lwipMutex. No lwIP callback asks for stackMu, and neither does the code that they call
// (the protector of the app is among it, for the socket of a name lookup: it must never connect or close a device).
//
// It needs no time limit: a Close that hangs, hangs at lwipMutex, and the next configure needs that same lock to build
// its stack. So stackMu makes no start wait that would not wait anyway, and a limit would only let the two meet again.
// That a dead server cannot hold lwipMutex against a Close is N-2 in third_party/go-tun2socks/PATCHES.md.
var stackMu sync.Mutex

// stackCount is how many lwIP stacks this process has configured. Guarded by stackMu.
var stackCount uint64

// configureDevice is only changed by tests.
var configureDevice = lwip2transport.ConfigureDeviceWithRelay

// errNotTheLast: another device has been connected since the one that should be restarted.
var errNotTheLast = errors.New("another remote device has been connected meanwhile")

// ConnectRemoteDevice connects a new device. It takes the place of any other one: a device that is still open is closed.
//
// So the last configure wins, and that need not be the newest start: a cancelled start that is held up just before this
// call still closes the device of a newer one. Nothing in here can tell the two apart, so the caller must not let a
// cancelled start get this far. For a restart, which knows its old device, there is [RestartRemoteDevice].
func ConnectRemoteDevice(ctx context.Context, sd transport.StreamDialer, pr packetrelay.PacketRelay) (*RemoteDevice, error) {
	return connectRemoteDevice(ctx, sd, pr, nil)
}

// RestartRemoteDevice is [ConnectRemoteDevice] for who builds a device again in place of old, closed or not. It takes only
// the place of old: when another device has been connected since, it leaves that one alone and returns OperationCanceled.
// Without this a restart that comes late closes the device of a newer start, which then carries nothing.
func RestartRemoteDevice(ctx context.Context, old *RemoteDevice, sd transport.StreamDialer, pr packetrelay.PacketRelay) (*RemoteDevice, error) {
	if old == nil {
		return nil, errors.New("the old device must be provided")
	}
	return connectRemoteDevice(ctx, sd, pr, old)
}

// connectRemoteDevice connects a new device; when old is not nil, only if old is the last one.
func connectRemoteDevice(ctx context.Context, sd transport.StreamDialer, pr packetrelay.PacketRelay, old *RemoteDevice) (_ *RemoteDevice, err error) {
	if sd == nil {
		return nil, errors.New("StreamDialer must be provided")
	}
	if pr == nil {
		return nil, errors.New("PacketRelay must be provided")
	}
	if ctx.Err() != nil {
		return nil, errCancelled(ctx.Err())
	}

	dev := &RemoteDevice{sd: sd, pr: pr}
	checkCtx, cancelCheck := context.WithCancel(context.Background())
	dev.cancelCheck = cancelCheck
	defer func() {
		if err != nil {
			cancelCheck()
		}
	}()
	dev.tcpCheckDone.Go(func() {
		defer cancelCheck()
		dev.checkTCPHealthAndUpdate(checkCtx)
	})
	if err := dev.configureStack(old); errors.Is(err, errNotTheLast) {
		return nil, errCancelled(err)
	} else if err != nil {
		return nil, errSetupHandler("remote device failed to configure network stack", err)
	}
	slog.Debug("remote device lwIP network stack configured")

	return dev, nil
}

func (dev *RemoteDevice) configureStack(old *RemoteDevice) error {
	stackMu.Lock()
	defer stackMu.Unlock()
	if old != nil && old.stackNumber != stackCount {
		return errNotTheLast
	}
	ipDev, err := configureDevice(dev.sd, dev.pr)
	if err != nil {
		return err
	}
	stackCount++
	dev.stackNumber = stackCount
	dev.ReadWriteCloser = &onceCloseDevice{IPDevice: ipDev}
	return nil
}

// Close closes the connection to the Outline server.
//
// It is safe to call Close more than once and from several goroutines (for
// example the owner and a [RelayTraffic] goroutine that reached EOF): the lwIP
// device is closed exactly once.
func (dev *RemoteDevice) Close() (err error) {
	if dev.cancelCheck != nil {
		dev.cancelCheck()
	}
	if dev.ReadWriteCloser != nil {
		err = dev.ReadWriteCloser.Close()
	}
	return
}

func (d *RemoteDevice) GetHealthStatus() error {
	d.tcpCheckDone.Wait()
	d.tcpMu.Lock()
	defer d.tcpMu.Unlock()
	return d.tcpErr
}

// CheckServer asks the server again, through the dialer of this device, and blocks until it answers or timeout is over.
// It leaves the result of [RemoteDevice.GetHealthStatus] alone. An error means "no answer in this time": the phone may
// be offline or slow just as well as the server dead.
func (d *RemoteDevice) CheckServer(timeout time.Duration) error {
	if d.sd == nil {
		return errors.New("the device has no StreamDialer")
	}
	return connectivity.CheckTCPConnectivityWithin(timeout, d.sd)
}

func (d *RemoteDevice) checkTCPHealthAndUpdate(ctx context.Context) {
	slog.Debug("remote device is checking TCP health status...")
	err := connectivity.CheckTCPConnectivityContext(ctx, d.sd)
	if ctx.Err() != nil && err != nil {
		// Closed meanwhile: that says nothing about the server.
		err = errCancelled(ctx.Err())
	}

	d.tcpMu.Lock()
	defer d.tcpMu.Unlock()
	if d.tcpErr = err; d.tcpErr == nil {
		slog.Info("remote device TCP is healthy")
	} else {
		slog.Warn("remote device TCP is not healthy", "err", redact.Err(d.tcpErr))
	}
}

func errSetupHandler(msg string, cause error) error {
	slog.Error(msg, "err", redact.Err(cause))
	return perrs.PlatformError{
		Code:    perrs.SetupTrafficHandlerFailed,
		Message: msg,
		Cause:   perrs.ToPlatformError(cause),
	}
}

// onceCloseDevice wraps the outline-sdk lwIP device so that it is closed
// exactly once.
//
// lwip2transport's Close checks and closes its done channel without a lock, so
// two concurrent calls (the owner's Close and a RelayTraffic goroutine closing
// its destination at EOF) can both get past the check: the second close of
// the channel panics and the lwIP stack is closed twice, which frees the UDP
// listener pcb twice (defect N-1). Concurrent callers of Close block until the
// first call has finished and all get its result.
//
// The SDK also closes a device by itself when the next one is configured, past this wrapper. stackMu keeps the two apart.
type onceCloseDevice struct {
	network.IPDevice

	closeOnce sync.Once
	closeErr  error
}

func (d *onceCloseDevice) Close() error {
	d.closeOnce.Do(func() {
		stackMu.Lock()
		defer stackMu.Unlock()
		d.closeErr = d.IPDevice.Close()
	})
	return d.closeErr
}

// WriteTo implements [io.WriterTo] so that io.Copy keeps using the device's own
// WriteTo (no intermediate buffer), as it did before the device was wrapped.
func (d *onceCloseDevice) WriteTo(w io.Writer) (int64, error) {
	if wt, ok := d.IPDevice.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return io.Copy(w, struct{ io.Reader }{d.IPDevice})
}
