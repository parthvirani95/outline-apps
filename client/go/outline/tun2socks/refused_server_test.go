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
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"localhost/client/go/outline"
	"localhost/client/go/outline/platerrors"
)

// The whole way of the app: a real Shadowsocks client, a server whose port is closed.
func TestConnectRemoteDevice_ClosedServerPortIsReportedAtOnce(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.Addr().(*net.TCPAddr).Port
	require.NoError(t, l.Close())

	config := &outline.ClientConfig{DataDir: t.TempDir()}
	created := config.New("test", fmt.Sprintf("transport: ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTpTRUNSRVQ@127.0.0.1:%d/", port))
	require.Nil(t, created.Error)

	start := time.Now()
	connected := ConnectRemoteDevice(created.Client)
	require.Nil(t, connected.Error)
	defer connected.Device.Close()

	health := connected.Device.GetHealthStatus()
	require.NotNil(t, health)
	require.Equal(t, platerrors.ProxyServerUnreachable, health.Code)
	require.Less(t, time.Since(start), 400*time.Millisecond)
}
