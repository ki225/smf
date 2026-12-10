package processor

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"go.mongodb.org/mongo-driver/v2/bson"

	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/smf/internal/pfcp/pfcptype"
	"github.com/free5gc/smf/pkg/factory"
)

type generationPFCPClient struct {
	fakeActivePFCPClient
	requests []message.Message
}

func (c *generationPFCPClient) SendSessionEstablishmentRequest(
	_ context.Context, request *message.SessionEstablishmentRequest, addr *net.UDPAddr, localSEID uint64,
) (*message.SessionEstablishmentResponse, error) {
	c.requests = append(c.requests, request)
	return message.NewSessionEstablishmentResponse(0, 0, localSEID, request.Sequence(), 0,
		ie.NewCause(ie.CauseRequestAccepted), ie.NewFSEID(201, addr.IP.To4(), nil)), nil
}

func (c *generationPFCPClient) SendSessionModificationRequest(
	_ context.Context, request *message.SessionModificationRequest, _ *net.UDPAddr, localSEID uint64,
) (*message.SessionModificationResponse, error) {
	c.requests = append(c.requests, request)
	return message.NewSessionModificationResponse(0, 0, localSEID, request.Sequence(), 0,
		ie.NewCause(ie.CauseRequestAccepted)), nil
}

func requireSessionGeneration(t *testing.T, request message.Message, enterprise uint16, generation int64, present bool) {
	t.Helper()
	wire := make([]byte, request.MarshalLen())
	require.NoError(t, request.MarshalTo(wire))
	parsed, err := message.Parse(wire)
	require.NoError(t, err)
	var fields []*ie.IE
	switch msg := parsed.(type) {
	case *message.SessionEstablishmentRequest:
		fields = msg.IEs
	case *message.SessionModificationRequest:
		fields = msg.IEs
	case *message.SessionDeletionRequest:
		fields = msg.IEs
	default:
		t.Fatalf("unexpected request %T", parsed)
	}
	count := 0
	for _, field := range fields {
		if field.Type != takeoverGenerationIE {
			continue
		}
		count++
		require.Equal(t, enterprise, field.EnterpriseID)
		require.Len(t, field.Payload, 9)
		require.Equal(t, byte(1), field.Payload[0])
		require.Equal(t, uint64(generation), binary.BigEndian.Uint64(field.Payload[1:]))
	}
	if present {
		require.Equal(t, 1, count)
	} else {
		require.Zero(t, count)
	}
}

func newGenerationSession(t *testing.T) (*Processor, *smf_context.SMContext, *smf_context.UPF, *generationPFCPClient) {
	t.Helper()
	require.NoError(t, smf_context.InitSmfContext(&factory.Config{
		Info: &factory.Info{Version: "1.0.0", Description: "PFCP generation fencing"},
		Configuration: &factory.Configuration{
			Sbi:  &factory.Sbi{RegisterIPv4: "127.0.0.1", BindingIPv4: "127.0.0.1"},
			PFCP: &factory.PFCP{ExternalAddr: "127.0.0.1", NodeID: "127.0.0.1"},
		},
	}))
	nodeID := pfcptype.NodeID{NodeIdType: pfcptype.NodeIdTypeIpv4Address, IP: net.IPv4(192, 0, 2, 202).To4()}
	upf := smf_context.NewUPF(&nodeID, nil)
	upf.EstablishAssociation(t.Context())
	t.Cleanup(func() {
		upf.CancelAssociation()
		smf_context.RemoveUPFNodeByNodeID(nodeID)
	})
	sm := smf_context.NewSMContext("imsi-208930000000202", 10)
	t.Cleanup(func() { smf_context.RemoveSMContext(sm.Ref) })
	sm.PFCPContext[nodeID.String()] = &smf_context.PFCPSessionContext{NodeID: nodeID, LocalSEID: 101}
	client := &generationPFCPClient{}
	client.deleteCtx = func(_ context.Context, req *message.SessionDeletionRequest, _ *net.UDPAddr,
		localSEID uint64,
	) (*message.SessionDeletionResponse, error) {
		client.requests = append(client.requests, req)
		return message.NewSessionDeletionResponse(0, 0, localSEID, req.Sequence(), 0,
			ie.NewCause(ie.CauseRequestAccepted)), nil
	}
	p := &Processor{}
	p.SetActivePFCPClient(client)
	return p, sm, upf, client
}

func TestSessionWritesCarryOwnershipGeneration(t *testing.T) {
	for _, tc := range []struct {
		name       string
		set        string
		enterprise uint16
		generation int64
		present    bool
	}{
		{"initial owner", "smf-set", 4242, 1, true},
		{"new owner", "smf-set", 4242, 0x0102030405060708, true},
		{"enterprise disabled", "smf-set", 0, 2, false},
		{"outside SMF Set", "", 4242, 2, false},
		{"not persisted", "smf-set", 4242, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, sm, upf, client := newGenerationSession(t)
			p.takeoverSet, p.takeoverEnterpriseID = tc.set, tc.enterprise
			sm.OwnershipGeneration = tc.generation
			state := &PFCPState{upf: upf}
			results := make(chan SendPfcpResult, 1)
			p.establishPfcpSession(sm, state, results)
			require.Equal(t, SendPfcpResult{Status: smf_context.SessionEstablishSuccess}, <-results)
			_, err := p.sendSessionModificationRequest(sm, state)
			require.NoError(t, err)
			// Rollback and association release must carry the same token as normal deletion.
			session := sm.PFCPContext[upf.NodeID.String()]
			require.NoError(t, p.deleteEstablishedPfcpSession(upf, sm, session.LocalSEID, session.RemoteSEID))
			require.NoError(t, p.deleteAssociationPFCPSession(t.Context(), upf, sm, session))
			session.RemoteSEID = 201
			p.deletePfcpSession(upf, sm, results)
			require.Equal(t, SendPfcpResult{Status: smf_context.SessionReleaseSuccess}, <-results)
			require.Len(t, client.requests, 5)
			for _, request := range client.requests {
				requireSessionGeneration(t, request, tc.enterprise, tc.generation, tc.present)
			}
		})
	}
}

func TestSessionDeletionRetriesKeepGeneration(t *testing.T) {
	p, sm, _, client := newGenerationSession(t)
	p.takeoverSet, p.takeoverEnterpriseID, sm.OwnershipGeneration = "smf-set", 4242, 7
	client.deleteCtx = func(_ context.Context, req *message.SessionDeletionRequest, _ *net.UDPAddr,
		localSEID uint64,
	) (*message.SessionDeletionResponse, error) {
		client.requests = append(client.requests, req)
		if len(client.requests) == 1 {
			return nil, context.DeadlineExceeded
		}
		return message.NewSessionDeletionResponse(0, 0, localSEID, req.Sequence(), 0,
			ie.NewCause(ie.CauseRequestAccepted)), nil
	}
	_, err := sendSessionDeletion(t.Context(), client, &net.UDPAddr{}, 101, 201, time.Nanosecond,
		p.sessionGenerationIEs(sm)...)
	require.NoError(t, err)
	require.Len(t, client.requests, 2)
	for _, request := range client.requests {
		requireSessionGeneration(t, request, 4242, 7, true)
	}
}

func TestQuotaModificationCarriesOwnershipGeneration(t *testing.T) {
	p, sm, upfs := quotaChargingSession(t, 1)
	p.takeoverSet, p.takeoverEnterpriseID, sm.OwnershipGeneration = "smf-set", 4242, 8
	upf := upfs[0]
	rule := sm.UrrTable[upf.UUID()][1].Rule
	_, associationGeneration := upf.AssociationStateAndGeneration()
	target := &chargingQuotaTarget{
		upf: upf, upfID: upf.UUID(), peerIP: upf.NodeID.String(), generation: associationGeneration,
		localSEID: 100, remoteSEID: 200, rules: []*smf_context.URR{rule}, values: []smf_context.URR{*rule},
	}
	client := &generationPFCPClient{}
	p.SetActivePFCPClient(client)
	require.NoError(t, p.deliverChargingTarget(t.Context(), sm, target))
	require.True(t, target.done)
	require.Len(t, client.requests, 1)
	requireSessionGeneration(t, client.requests[0], 4242, 8, true)
}

func TestMongoEstablishmentUsesPersistedGeneration(t *testing.T) {
	p, sm, upf, client := newGenerationSession(t)
	connectOwnershipTestStore(t, p)
	p.takeoverSet, p.takeoverEnterpriseID = "smf-set", 4242
	t.Cleanup(func() { deleteMongoTestSMContext(t, p, sm.Ref) })
	require.NoError(t, p.createSMContextSnapshot(sm))
	var doc smContextDocument
	require.NoError(t, p.smContextStore.(*mongoSMContextStore).collection.FindOne(t.Context(),
		bson.M{"_id": strings.TrimPrefix(sm.Ref, "urn:uuid:")}).Decode(&doc))
	require.Equal(t, int64(1), doc.Generation)
	results := make(chan SendPfcpResult, 1)
	p.establishPfcpSession(sm, &PFCPState{upf: upf}, results)
	require.Equal(t, SendPfcpResult{Status: smf_context.SessionEstablishSuccess}, <-results)
	require.Len(t, client.requests, 1)
	requireSessionGeneration(t, client.requests[0], 4242, doc.Generation, true)
}
