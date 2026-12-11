package factory_test

import (
	"testing"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/stretchr/testify/require"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/smf/pkg/factory"
	"github.com/free5gc/util/nfheartbeat"
)

func TestSnssaiInfoItem(t *testing.T) {
	testcase := []struct {
		Name     string
		Snssai   *models.Snssai
		DnnInfos []*factory.SnssaiDnnInfoItem
	}{
		{
			Name: "Default",
			Snssai: &models.Snssai{
				Sst: int32(1),
				Sd:  "010203",
			},
			DnnInfos: []*factory.SnssaiDnnInfoItem{
				{
					Dnn: "internet",
					DNS: &factory.DNS{
						IPv4Addr: "8.8.8.8",
					},
				},
			},
		},
		{
			Name: "Empty SD",
			Snssai: &models.Snssai{
				Sst: int32(1),
			},
			DnnInfos: []*factory.SnssaiDnnInfoItem{
				{
					Dnn: "internet2",
					DNS: &factory.DNS{
						IPv4Addr: "1.1.1.1",
					},
				},
			},
		},
	}

	for _, tc := range testcase {
		t.Run(tc.Name, func(t *testing.T) {
			snssaiInfoItem := factory.SnssaiInfoItem{
				SNssai:   tc.Snssai,
				DnnInfos: tc.DnnInfos,
			}

			ok, err := snssaiInfoItem.Validate()
			require.True(t, ok)
			require.Nil(t, err)
		})
	}
}

func TestSnssaiUpfInfoItem(t *testing.T) {
	testcase := []struct {
		Name     string
		Snssai   *models.Snssai
		DnnInfos []*factory.DnnUpfInfoItem
	}{
		{
			Name: "Default",
			Snssai: &models.Snssai{
				Sst: int32(1),
				Sd:  "010203",
			},
			DnnInfos: []*factory.DnnUpfInfoItem{
				{
					Dnn: "internet",
				},
			},
		},
		{
			Name: "Empty SD",
			Snssai: &models.Snssai{
				Sst: int32(1),
			},
			DnnInfos: []*factory.DnnUpfInfoItem{
				{
					Dnn: "internet2",
				},
			},
		},
	}

	for _, tc := range testcase {
		t.Run(tc.Name, func(t *testing.T) {
			snssaiInfoItem := factory.SnssaiUpfInfoItem{
				SNssai:         tc.Snssai,
				DnnUpfInfoList: tc.DnnInfos,
			}

			ok, err := snssaiInfoItem.Validate()
			require.True(t, ok)
			require.Nil(t, err)
		})
	}
}

func TestSmfEventExposureResourcePrefix(t *testing.T) {
	require.Equal(t, "/nsmf-event-exposure/v1", factory.SmfEventExposureResUriPrefix)
}

func TestUPNodeNupfEeApiRootValidation(t *testing.T) {
	testCases := []struct {
		name       string
		nodeType   string
		apiRoot    string
		wantValid  bool
		wantStored string
	}{
		{name: "omitted", nodeType: "UPF", wantValid: true},
		{
			name:       "http deployment prefix",
			nodeType:   "UPF",
			apiRoot:    "http://upf.example.com:8080/deployment",
			wantValid:  true,
			wantStored: "http://upf.example.com:8080/deployment",
		},
		{
			name:       "remove trailing slashes only",
			nodeType:   "UPF",
			apiRoot:    "https://upf.example.com/prefix///",
			wantValid:  true,
			wantStored: "https://upf.example.com/prefix",
		},
		{name: "whitespace", nodeType: "UPF", apiRoot: " ", wantValid: false},
		{name: "relative", nodeType: "UPF", apiRoot: "/upf", wantValid: false},
		{name: "unsupported scheme", nodeType: "UPF", apiRoot: "ftp://upf.example.com", wantValid: false},
		{name: "hostless", nodeType: "UPF", apiRoot: "https:///upf", wantValid: false},
		{name: "userinfo", nodeType: "UPF", apiRoot: "https://user@upf.example.com", wantValid: false},
		{name: "query", nodeType: "UPF", apiRoot: "https://upf.example.com?x=1", wantValid: false},
		{name: "empty query", nodeType: "UPF", apiRoot: "https://upf.example.com?", wantValid: false},
		{name: "fragment", nodeType: "UPF", apiRoot: "https://upf.example.com#part", wantValid: false},
		{
			name:      "service path",
			nodeType:  "UPF",
			apiRoot:   "https://upf.example.com/nupf-ee/v1",
			wantValid: false,
		},
		{
			name:      "resource path",
			nodeType:  "UPF",
			apiRoot:   "https://upf.example.com/ee-subscriptions/subscription-1",
			wantValid: false,
		},
		{name: "AN endpoint", nodeType: "AN", apiRoot: "https://upf.example.com", wantValid: false},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			config := validConfigWithNupfEeApiRoot(tc.nodeType, tc.apiRoot)
			valid, err := config.Validate()
			if tc.wantValid {
				require.NoError(t, err)
				require.True(t, valid)
				require.Equal(t, tc.wantStored, config.Configuration.UserPlaneInformation.UPNodes["node"].NupfEeApiRoot)
				return
			}
			require.Error(t, err)
			require.False(t, valid)
		})
	}
}

func validConfigWithNupfEeApiRoot(nodeType, apiRoot string) *factory.Config {
	node := &factory.UPNode{
		Type:          nodeType,
		NodeID:        "127.0.0.8",
		ANIP:          "127.0.0.8",
		NupfEeApiRoot: apiRoot,
	}

	return &factory.Config{
		Info: &factory.Info{Version: "1.0.7"},
		Configuration: &factory.Configuration{
			SmfName: "smf",
			Sbi: &factory.Sbi{
				Scheme:       "http",
				BindingIPv4:  "127.0.0.2",
				RegisterIPv4: "127.0.0.2",
			},
			PFCP: &factory.PFCP{
				ListenAddr:   "127.0.0.1",
				ExternalAddr: "127.0.0.1",
				NodeID:       "127.0.0.1",
			},
			NrfUri: "http://127.0.0.10:8000",
			UserPlaneInformation: factory.UserPlaneInformation{
				UPNodes: map[string]*factory.UPNode{"node": node},
				Links: []*factory.UPLink{
					{A: "node", B: "node"},
				},
			},
			ServiceNameList: []string{"nsmf-pdusession"},
			SNssaiInfo: []*factory.SnssaiInfoItem{
				{
					SNssai: &models.Snssai{Sst: 1, Sd: "010203"},
					DnnInfos: []*factory.SnssaiDnnInfoItem{
						{Dnn: "internet", DNS: &factory.DNS{IPv4Addr: "8.8.8.8"}},
					},
				},
			},
			T3591: &factory.TimerValue{Enable: true, ExpireTime: time.Second, MaxRetryTimes: 1},
			T3592: &factory.TimerValue{Enable: true, ExpireTime: time.Second, MaxRetryTimes: 1},
		},
		Logger: &factory.Logger{Level: "info"},
	}
}

func TestGetNfHeartBeatTimer(t *testing.T) {
	tests := []struct {
		name string
		cfg  *factory.Config
		want int32
	}{
		{
			name: "no configuration section",
			cfg:  &factory.Config{},
			want: nfheartbeat.DefaultTimer,
		},
		{
			name: "option absent",
			cfg:  &factory.Config{Configuration: &factory.Configuration{}},
			want: nfheartbeat.DefaultTimer,
		},
		{
			name: "option set",
			cfg:  &factory.Config{Configuration: &factory.Configuration{NfHeartBeatTimer: 45}},
			want: 45,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.GetNfHeartBeatTimer(); got != tt.want {
				t.Errorf("GetNfHeartBeatTimer() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestNfHeartBeatTimerRange(t *testing.T) {
	// The range(1|3600) struct tag cannot reference constants; keep it aligned
	// with the bounds the NRF profile validator enforces.
	if nfheartbeat.MinTimer != 1 || nfheartbeat.MaxTimer != 3600 {
		t.Fatalf("range(1|3600) tag out of sync with nfheartbeat bounds [%d, %d]",
			nfheartbeat.MinTimer, nfheartbeat.MaxTimer)
	}

	tests := []struct {
		name    string
		timer   int32
		wantErr bool
	}{
		{name: "absent is optional", timer: 0},
		{name: "lower bound", timer: nfheartbeat.MinTimer},
		{name: "upper bound of 1 hour", timer: nfheartbeat.MaxTimer},
		{name: "above the upper bound", timer: nfheartbeat.MaxTimer + 1, wantErr: true},
		{name: "negative", timer: -1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := govalidator.ValidateStruct(&factory.Configuration{NfHeartBeatTimer: tt.timer})

			fieldErr := govalidator.ErrorByField(err, "NfHeartBeatTimer")
			if gotErr := fieldErr != ""; gotErr != tt.wantErr {
				t.Errorf("nfHeartBeatTimer %d: field error = %q, want error %v", tt.timer, fieldErr, tt.wantErr)
			}
		})
	}
}

// Exercise parsed NF config through the same startup configuration API and
// generated NRF client used in production. No deployment files are modified.

func TestEagerTakeoverConfigValidation(t *testing.T) {
	setup := func(p *factory.PFCP) {
		p.AssociationMode, p.SMFSetID, p.ActiveSetLease = "sset", "smf.set.example.org", true
	}
	for _, tc := range []struct {
		name        string
		eager       *factory.EagerTakeover
		mutate      func(*factory.PFCP)
		wantValid   bool
		wantWorkers int
		wantEnabled bool
	}{
		{name: "omitted", wantValid: true, wantWorkers: 16},
		{name: "enabled default", eager: &factory.EagerTakeover{Enabled: true}, mutate: setup,
			wantValid: true, wantWorkers: 16, wantEnabled: true},
		{name: "explicit", eager: &factory.EagerTakeover{Enabled: true, Concurrency: 256}, mutate: setup,
			wantValid: true, wantWorkers: 256, wantEnabled: true},
		{name: "minimum", eager: &factory.EagerTakeover{Enabled: true, Concurrency: 1}, mutate: setup,
			wantValid: true, wantWorkers: 1, wantEnabled: true},
		{name: "disabled ignores set", eager: &factory.EagerTakeover{Concurrency: 8}, wantValid: true, wantWorkers: 8},
		{name: "too many", eager: &factory.EagerTakeover{Enabled: true, Concurrency: 257}, mutate: setup},
		{name: "negative", eager: &factory.EagerTakeover{Enabled: true, Concurrency: -1}, mutate: setup},
		{name: "needs lease and set", eager: &factory.EagerTakeover{Enabled: true}},
		{name: "needs lease", eager: &factory.EagerTakeover{Enabled: true},
			mutate: func(p *factory.PFCP) { setup(p); p.ActiveSetLease = false }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := validConfigWithNupfEeApiRoot("UPF", "")
			pfcp := config.Configuration.PFCP
			if tc.mutate != nil {
				tc.mutate(pfcp)
			}
			pfcp.EagerTakeover = tc.eager
			valid, err := config.Validate()
			if !tc.wantValid {
				require.Error(t, err)
				require.False(t, valid)
				return
			}
			require.NoError(t, err)
			require.True(t, valid)
			require.Equal(t, tc.wantEnabled, pfcp.EagerTakeoverEnabled())
			require.Equal(t, tc.wantWorkers, pfcp.EagerTakeoverConcurrency())
		})
	}
}

func TestN4VIPAgentConfigValidation(t *testing.T) {
	setup := func(p *factory.PFCP) {
		p.AssociationMode, p.SMFSetID, p.ActiveSetLease = "sset", "smf.set.example.org", true
		p.SharedN4VIPInterface, p.ListenAddr, p.ExternalAddr = "n4", "10.0.0.32", "10.0.0.32"
		p.TakeoverEnterpriseID = 32473
		p.N4VIPAgent = &factory.N4VIPAgent{Socket: "/run/smf-ha/agent.sock"}
	}
	for _, tc := range []struct {
		name      string
		mutate    func(*factory.PFCP)
		wantValid bool
	}{
		{name: "valid", wantValid: true},
		{name: "needs the UPF to enforce the generation", mutate: func(p *factory.PFCP) { p.TakeoverEnterpriseID = 0 }},
		{name: "needs a shared VIP", mutate: func(p *factory.PFCP) { p.SharedN4VIPInterface = "" }},
		{name: "needs an absolute socket", mutate: func(p *factory.PFCP) { p.N4VIPAgent.Socket = "agent.sock" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := validConfigWithNupfEeApiRoot("UPF", "")
			pfcp := config.Configuration.PFCP
			setup(pfcp)
			if tc.mutate != nil {
				tc.mutate(pfcp)
			}
			valid, err := config.Validate()
			if !tc.wantValid {
				require.Error(t, err)
				require.False(t, valid)
				return
			}
			require.NoError(t, err)
			require.True(t, valid)
		})
	}
}

func TestActiveSetEndpointSliceConfigValidation(t *testing.T) {
	for _, tc := range []struct {
		name      string
		slice     *factory.ActiveSetEndpointSlice
		lease     bool
		wantValid bool
		wantName  string
	}{
		{name: "default name", slice: &factory.ActiveSetEndpointSlice{Service: "smf-sbi"}, lease: true,
			wantValid: true, wantName: "smf-sbi-active"},
		{name: "explicit name", slice: &factory.ActiveSetEndpointSlice{Service: "smf-sbi", Name: "smf-active"},
			lease: true, wantValid: true, wantName: "smf-active"},
		{name: "needs the Lease", slice: &factory.ActiveSetEndpointSlice{Service: "smf-sbi"}},
		{name: "needs a service", slice: &factory.ActiveSetEndpointSlice{}, lease: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := validConfigWithNupfEeApiRoot("UPF", "")
			pfcp := config.Configuration.PFCP
			if tc.lease {
				pfcp.AssociationMode, pfcp.SMFSetID, pfcp.ActiveSetLease = "sset", "smf.set.example.org", true
			}
			pfcp.ActiveSetEndpointSlice = tc.slice
			valid, err := config.Validate()
			if !tc.wantValid {
				require.Error(t, err)
				require.False(t, valid)
				return
			}
			require.NoError(t, err)
			require.True(t, valid)
			require.Equal(t, tc.wantName, tc.slice.SliceName())
		})
	}
}
