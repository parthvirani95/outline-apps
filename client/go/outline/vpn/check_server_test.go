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
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/transport"
)

// answeringServer is a web server that can fall silent: it still takes connections and requests, and never answers.
type answeringServer struct {
	silent atomic.Bool
	dials  atomic.Int32
	addr   string
}

func startAnsweringServer(t *testing.T) *answeringServer {
	s := &answeringServer{}
	stop := make(chan struct{})
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.silent.Load() {
			<-stop
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(web.Close)
	t.Cleanup(func() { close(stop) }) // runs first
	s.addr = web.Listener.Addr().(*net.TCPAddr).String()
	return s
}

func (s *answeringServer) DialStream(ctx context.Context, _ string) (transport.StreamConn, error) {
	s.dials.Add(1)
	return (&transport.TCPDialer{}).DialStream(ctx, s.addr)
}

func TestCheckServerAsksAgain(t *testing.T) {
	server := startAnsweringServer(t)
	dev, err := ConnectRemoteDevice(context.Background(), server, noRelay{})
	require.NoError(t, err)
	defer dev.Close()
	require.NoError(t, dev.GetHealthStatus())

	before := server.dials.Load()
	require.NoError(t, dev.CheckServer(2*time.Second))
	require.Greater(t, server.dials.Load(), before, "the stored answer is no answer")

	server.silent.Store(true)
	start := time.Now()
	require.Error(t, dev.CheckServer(time.Second))
	require.Less(t, time.Since(start), 3*time.Second)
	require.NoError(t, dev.GetHealthStatus(), "the result of the connect stays")

	server.silent.Store(false)
	require.NoError(t, dev.CheckServer(2*time.Second))
}

func TestCheckServerWithoutDialer(t *testing.T) {
	require.Error(t, (&RemoteDevice{}).CheckServer(time.Second))
}
