package vpn

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/transport"
)

// The line a failed server really writes to the log of the phone: it says that it failed, never where.
func TestRemoteDevice_FailedServerIsLoggedWithoutItsAddress(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(before) })

	dead := transport.FuncStreamDialer(func(context.Context, string) (transport.StreamConn, error) {
		return nil, errors.New("dial tcp 192.0.2.7:8388: no route to host")
	})
	dev, err := ConnectRemoteDevice(context.Background(), dead, noRelay{})
	require.NoError(t, err)
	health := dev.GetHealthStatus()
	require.NoError(t, dev.Close())

	require.ErrorContains(t, health, "192.0.2.7", "the caller gets the whole error")
	require.Contains(t, log.String(), "remote device TCP is not healthy")
	require.NotContains(t, log.String(), "192.0.2.7")
	require.NotContains(t, log.String(), "8388")
}
