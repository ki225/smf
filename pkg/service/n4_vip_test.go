package service

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWaitForN4VIPRequiresLocalAddress(t *testing.T) {
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 || !hasN4VIP(iface.Name, "127.0.0.1") {
			continue
		}
		require.True(t, waitForN4VIP(t.Context(), iface.Name, "127.0.0.1"))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		require.False(t, waitForN4VIP(ctx, iface.Name, "127.0.0.1"))
		require.False(t, hasN4VIP(iface.Name, "192.0.2.99"))
		return
	}
	t.Skip("IPv4 loopback interface is unavailable")
}
