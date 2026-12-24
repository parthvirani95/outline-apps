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

package vpn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/network/packetrelay"
	"golang.getoutline.org/sdk/transport"

	perrs "localhost/client/go/outline/platerrors"
)

type noRelay struct{}

func (noRelay) NewAssociation() (packetrelay.PacketSender, packetrelay.PacketReceiver, error) {
	return nil, nil, errors.New("not used")
}

// A server that never answers: who waits for the health status is freed by Close, not by the timeout of the check.
func TestRemoteDevice_CloseEndsRunningHealthCheck(t *testing.T) {
	dialing := make(chan struct{}, 8)
	silent := transport.FuncStreamDialer(func(ctx context.Context, _ string) (transport.StreamConn, error) {
		dialing <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	dev, err := ConnectRemoteDevice(context.Background(), silent, noRelay{})
	require.NoError(t, err)
	<-dialing

	status := make(chan error, 1)
	go func() { status <- dev.GetHealthStatus() }()
	select {
	case <-status:
		t.Fatal("the check must still run")
	case <-time.After(200 * time.Millisecond):
	}

	require.NoError(t, dev.Close())
	select {
	case err := <-status:
		// Not a failed server: the app counts those.
		require.Equal(t, perrs.OperationCanceled, perrs.ToPlatformError(err).Code)
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Close did not end the health check")
	}
}
