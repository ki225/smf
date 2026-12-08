package service

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/free5gc/smf/pkg/factory"
)

func TestSharedNFInstanceIDSurvivesLeaderShutdown(t *testing.T) {
	const sharedID = "d93a422b-c803-4aac-9247-5edf51b27f90"
	t.Setenv(factory.SmfDefaultNfInstanceIdEnvVar, "9f7361de-cb53-4268-9573-d20ba031ea5e")
	cfg := &factory.Config{Configuration: &factory.Configuration{
		SharedNfInstanceId: sharedID,
	}}
	require.Equal(t, sharedID, cfg.GetNfInstanceId())

	// Shared mode must not call the NRF consumer's DELETE path on shutdown.
	leader := &SmfApp{cfg: cfg}
	require.NotPanics(t, leader.deregisterNFInstance)
}
