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

package tun2socks

import (
	"context"
	"errors"
	"math"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/network/packetrelay"
	"golang.getoutline.org/sdk/transport"

	perrs "localhost/client/go/outline/platerrors"
	"localhost/client/go/outline/vpn"
)

type noRelay struct{}

func (noRelay) NewAssociation() (packetrelay.PacketSender, packetrelay.PacketReceiver, error) {
	return nil, nil, errors.New("not used")
}

func TestCheckServerClampsAndClosed(t *testing.T) {
	for ms, want := range map[int64]time.Duration{
		math.MinInt64: 3 * time.Second,
		0:             3 * time.Second,
		2_999:         3 * time.Second,
		5_000:         5 * time.Second,
		20_000:        20 * time.Second,
		60_000:        20 * time.Second,
		math.MaxInt64: 20 * time.Second,
	} {
		require.Equal(t, want, checkServerTimeout(ms), ms)
	}

	var dials atomic.Int32
	refusing := transport.FuncStreamDialer(func(context.Context, string) (transport.StreamConn, error) {
		dials.Add(1)
		return nil, syscall.ECONNREFUSED
	})
	rd, err := vpn.ConnectRemoteDevice(context.Background(), refusing, noRelay{})
	require.NoError(t, err)
	d := newRemoteDevice(rd, nil)
	require.NotNil(t, d.GetHealthStatus())
	require.Equal(t, perrs.ProxyServerUnreachable, d.CheckServer(0).Code)
	require.EqualValues(t, 2, dials.Load())

	require.Nil(t, d.Close())
	require.Equal(t, errRemoteDeviceClosed(), d.CheckServer(0))
	require.EqualValues(t, 2, dials.Load(), "a closed device asks nobody")
	require.Equal(t, errRemoteDeviceClosed(), (&RemoteDevice{}).CheckServer(0))
}

func TestCheckServerDoesNotHoldClose(t *testing.T) {
	var dials atomic.Int32
	asked := make(chan struct{}, 8)
	silent := transport.FuncStreamDialer(func(ctx context.Context, _ string) (transport.StreamConn, error) {
		if dials.Add(1) == 1 {
			return nil, syscall.ECONNREFUSED // ends the check of the connect at once
		}
		asked <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	rd, err := vpn.ConnectRemoteDevice(context.Background(), silent, noRelay{})
	require.NoError(t, err)
	d := newRemoteDevice(rd, nil)
	require.NotNil(t, d.GetHealthStatus())

	start := time.Now()
	answer := make(chan *perrs.PlatformError, 1)
	go func() { answer <- d.CheckServer(0) }()
	<-asked

	closed := make(chan struct{})
	go func() {
		d.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-answer:
		t.Fatal("Close waited for the check")
	}
	select {
	case <-answer:
		t.Fatal("the check must still run")
	default:
	}
	require.NotNil(t, <-answer)
	require.GreaterOrEqual(t, time.Since(start), 3*time.Second, "it ends at its own limit")
}
