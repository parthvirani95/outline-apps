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

package connectivity

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/transport"

	"localhost/client/go/outline/platerrors"
)

func TestCheckTCP_ClosedPortEndsAtOnce(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := l.Addr().String()
	require.NoError(t, l.Close())

	var dials atomic.Int32
	sd := transport.FuncStreamDialer(func(ctx context.Context, _ string) (transport.StreamConn, error) {
		dials.Add(1)
		return (&transport.TCPDialer{}).DialStream(ctx, server)
	})
	start := time.Now()
	err = CheckTCPConnectivity(sd)

	// The other attempts would be spread over the ten seconds of the check.
	require.Less(t, time.Since(start), 2*time.Second)
	require.EqualValues(t, 1, dials.Load())
	// The app reads this code, so the type and the code stay as they are.
	require.Equal(t, platerrors.ProxyServerUnreachable, platerrors.ToPlatformError(err).Code)
}

func TestCheckTCP_ResetStillTriesTheOthers(t *testing.T) {
	var dials atomic.Int32
	sd := transport.FuncStreamDialer(func(context.Context, string) (transport.StreamConn, error) {
		dials.Add(1)
		return nil, fmt.Errorf("dial: %w", syscall.ECONNRESET)
	})
	urls := []string{"http://a.example/", "http://b.example/", "http://c.example/"}
	require.Error(t, CheckTCPConnectivityWithHTTP(1200*time.Millisecond, sd, urls))
	require.EqualValues(t, len(urls), dials.Load())
}
