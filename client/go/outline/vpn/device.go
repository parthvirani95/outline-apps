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
}

func ConnectRemoteDevice(ctx context.Context, sd transport.StreamDialer, pr packetrelay.PacketRelay) (_ *RemoteDevice, err error) {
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
	ipDev, err := lwip2transport.ConfigureDeviceWithRelay(dev.sd, dev.pr)
	if err != nil {
		return nil, errSetupHandler("remote device failed to configure network stack", err)
	}
	dev.ReadWriteCloser = &onceCloseDevice{IPDevice: ipDev}
	slog.Debug("remote device lwIP network stack configured")

	return dev, nil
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
type onceCloseDevice struct {
	network.IPDevice

	closeOnce sync.Once
	closeErr  error
}

func (d *onceCloseDevice) Close() error {
	d.closeOnce.Do(func() {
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
