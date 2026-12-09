package processor

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/free5gc/openapi/models"
	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/smf/pkg/factory"
)

type reportTakeoverTestApp struct {
	ProcessorSmf
	config *factory.Config
}

func (a reportTakeoverTestApp) Config() *factory.Config { return a.config }

func TestMongoReroutedReportTakesOverFromLiveOwnerAndRedirectsWhileBusy(t *testing.T) {
	for _, mode := range []string{"mpas", "sset"} {
		t.Run(mode, func(t *testing.T) {
			checkMongoReportTakeover(t, mode, false, false)
		})
	}
}

func TestMongoReportAtSharedVIPRecoversOrdinaryReport(t *testing.T) {
	checkMongoReportTakeover(t, "sset", true, false)
}

// A new SMF Set Lease holder recovers the session without waiting for the
// previous owner's heartbeat to expire.
func TestMongoReportAtSharedVIPRecoversAfterLeaseSupersession(t *testing.T) {
	checkMongoReportTakeover(t, "sset", true, true)
}

func checkMongoReportTakeover(t *testing.T, mode string, sharedVIP, supersede bool) {
	t.Helper()
	const set, upf, oldCP = "test.smfset.example.org", "192.0.2.58", "192.0.2.10"
	b, c := &Processor{takeoverSet: set}, &Processor{takeoverSet: set}
	connectOwnershipTestStore(t, b)
	connectOwnershipTestStore(t, c)
	store := b.smContextStore.(*mongoSMContextStore)

	fixture := newModIndSplitTestEnv(t)
	upfRestart := time.Now().UTC().Truncate(time.Second)
	fixture.sm.SelectedUPF.UPF.SetRecoveryTimeStamp(upfRestart)
	fixture.sm.UpCnxState = models.Smf_PDUSess_UpCnxState_ACTIVATED
	snapshot := fixture.sm.SnapshotForRecovery()
	require.NotNil(t, snapshot.Recovery)
	old := snapshot.PFCPSessions[upf]
	old.CPAddress = net.ParseIP(oldCP)
	snapshot.PFCPSessions[upf] = old
	smf_context.RemoveSMContext(snapshot.Ref)
	config := *factory.SmfConfig
	configuration := *config.Configuration
	config.Configuration = &configuration
	pfcpConfig := *configuration.PFCP
	pfcpConfig.AssociationMode = mode
	pfcpConfig.SMFSetID = set
	if sharedVIP {
		pfcpConfig.ListenAddr = oldCP
		pfcpConfig.ExternalAddr = oldCP
		pfcpConfig.ActiveSetLease = true
		pfcpConfig.SharedN4VIPInterface = "n4"
	}
	configuration.PFCP = &pfcpConfig
	configuration.SNssaiInfo = []*factory.SnssaiInfoItem{{
		SNssai: snapshot.SNSSAI, DnnInfos: []*factory.SnssaiDnnInfoItem{{Dnn: snapshot.DNN}},
	}}
	require.NoError(t, smf_context.InitSmfContext(&config))
	up := smf_context.GetUserPlaneInformation().UPFs[snapshot.SelectedUPF].UPF
	up.EstablishAssociation(t.Context())
	t.Cleanup(up.CancelAssociation)
	up.SetRecoveryTimeStamp(upfRestart)
	b.ProcessorSmf = reportTakeoverTestApp{ProcessorSmf: fixture.p.ProcessorSmf, config: &config}
	b.SetActivePFCPClient(fixture.pfcp)

	aOwner := uuid.NewString()
	ref := uuid.MustParse(snapshot.Ref).String()
	ownership := smContextOwnership{ownerID: aOwner, generation: 1, operation: uuid.NewString()}
	_, err := store.collection.InsertOne(t.Context(), smContextDocument{
		Ref: ref, Version: smContextSchemaVersion, Payload: []byte("{}"), TakeoverSet: set,
		OwnerID: aOwner, Generation: 1, Operation: ownership.operation,
	})
	require.NoError(t, err)
	t.Cleanup(func() { deleteMongoTestSMContext(t, b, ref) })
	require.NoError(t, store.save(t.Context(), snapshot, ownership))
	for _, owner := range []string{aOwner, b.sessionOwnerID} {
		_, err := store.takeoverOwners().InsertOne(t.Context(), bson.M{"_id": owner, "set": set, "seen": time.Now()})
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := store.takeoverOwners().DeleteMany(context.Background(), bson.M{"_id": bson.M{"$in": []string{aOwner, b.sessionOwnerID}}})
		require.NoError(t, err)
	})
	peer := &net.UDPAddr{IP: net.ParseIP(upf), Port: 8805}
	if sharedVIP {
		request := message.NewSessionReportRequest(0, 0, old.LocalSEID, 1, 0,
			ie.NewReportType(0, 0, 0, 1), ie.NewDownlinkDataReport(ie.NewPDRID(1)))
		_, err := store.collection.UpdateOne(t.Context(), ownership.filter(ref), bson.M{"$unset": bson.M{"operation": ""}})
		require.NoError(t, err)
		cause, seid, _ := b.HandleSessionReportRequestWithIEs(request, peer)
		require.Equal(t, ie.CauseSystemFailure, cause, "the report cannot bypass a live owner")
		require.Equal(t, old.RemoteSEID, seid)
		require.Empty(t, fixture.pfcp.requests)
		if supersede {
			require.NoError(t, b.SupersedeSMContextOwners(t.Context()))
		} else {
			_, err = store.takeoverOwners().UpdateOne(t.Context(), bson.M{"_id": aOwner},
				bson.M{"$set": bson.M{"seen": time.Now().Add(-time.Minute)}})
			require.NoError(t, err)
		}
		cause, seid, ies := b.HandleSessionReportRequestWithIEs(request, peer)
		require.Equal(t, ie.CauseRequestAccepted, cause)
		require.Equal(t, old.RemoteSEID, seid)
		require.Empty(t, ies)
		require.Len(t, fixture.pfcp.requests, 1)
		transfer := <-fixture.pfcp.requests
		require.Equal(t, old.RemoteSEID, transfer.SEID())
		require.Nil(t, transfer.NodeID)
		cp, err := transfer.CPFSEID.FSEID()
		require.NoError(t, err)
		require.True(t, cp.IPv4Address.Equal(net.ParseIP(oldCP)))
		return
	}
	request := message.NewSessionReportRequest(0, 0, 0, 1, 0,
		ie.NewFSEID(old.LocalSEID, old.CPAddress.To4(), nil), ie.NewReportType(0, 0, 0, 1),
		ie.NewDownlinkDataReport(ie.NewPDRID(1)))
	cause, _, _ := b.HandleSessionReportRequestWithIEs(request, peer)
	require.Equal(t, ie.CauseSystemFailure, cause, "A still has an in-flight operation")
	require.Empty(t, fixture.pfcp.requests)
	_, err = store.collection.UpdateOne(t.Context(), ownership.filter(ref), bson.M{"$unset": bson.M{"operation": ""}})
	require.NoError(t, err)
	_, err = b.lookupOrTakeoverSMContext(snapshot.Ref)
	require.ErrorIs(t, err, errTakeoverUnavailable, "ordinary SBI lookup must honor the live A heartbeat")

	request.DownlinkDataReport = nil
	cause, _, ies := b.HandleSessionReportRequestWithIEs(request, peer)
	require.Equal(t, ie.CauseConditionalIEMissing, cause)
	require.Len(t, ies, 1)
	offending, err := ies[0].OffendingIE()
	require.NoError(t, err)
	require.Equal(t, ie.DownlinkDataReport, offending)
	require.Empty(t, fixture.pfcp.requests)
	request.DownlinkDataReport = ie.NewDownlinkDataReport(ie.NewPDRID(1))
	request.ReportType = ie.NewReportType(0, 0, 1, 1)
	cause, _, ies = b.HandleSessionReportRequestWithIEs(request, peer)
	require.Equal(t, ie.CauseConditionalIEMissing, cause)
	require.Len(t, ies, 1)
	offending, err = ies[0].OffendingIE()
	require.NoError(t, err)
	require.Equal(t, ie.UsageReportWithinSessionReportRequest, offending)
	require.Empty(t, fixture.pfcp.requests)
	request.ReportType = ie.NewReportType(0, 0, 0, 1)

	cause, seid, ies := b.HandleSessionReportRequestWithIEs(request, peer)
	require.Equal(t, ie.CauseRequestAccepted, cause)
	require.Equal(t, old.RemoteSEID, seid)
	require.Len(t, ies, 1)
	require.Len(t, fixture.pfcp.requests, 1)
	transfer := <-fixture.pfcp.requests
	require.Equal(t, old.RemoteSEID, transfer.SEID())
	if mode == "sset" {
		require.Nil(t, transfer.NodeID, "SSET keeps the existing association")
	} else {
		require.NotNil(t, transfer.NodeID, "MPAS identifies the new association")
	}
	cp, err := ies[0].FSEID()
	require.NoError(t, err)
	require.True(t, cp.IPv4Address.Equal(smf_context.GetSelf().ExternalIP()))
	transferredCP, err := transfer.CPFSEID.FSEID()
	require.NoError(t, err)
	require.Equal(t, transferredCP, cp)
	owner, err := b.ReadSMContextOwner(t.Context(), snapshot.Ref)
	require.NoError(t, err)
	require.Equal(t, SMContextOwner{ID: b.sessionOwnerID, Generation: 2}, owner)

	local := smf_context.GetSMContextByRef(snapshot.Ref)
	require.NotNil(t, local)
	badLocalReport := message.NewSessionReportRequest(0, 0, cp.SEID, 2, 0, ie.NewReportType(0, 0, 0, 1))
	cause, seid, ies = b.HandleSessionReportRequestWithIEs(badLocalReport, peer)
	require.Equal(t, ie.CauseConditionalIEMissing, cause)
	require.Equal(t, old.RemoteSEID, seid)
	require.Len(t, ies, 1)
	offending, err = ies[0].OffendingIE()
	require.NoError(t, err)
	require.Equal(t, ie.DownlinkDataReport, offending)

	local.SMLock.Lock()
	err = b.beginSessionOperation(local)
	local.SMLock.Unlock()
	require.NoError(t, err)
	t.Cleanup(func() { b.endSessionOperation(local) })
	bAddr := smf_context.GetSelf().ExternalAddr
	smf_context.GetSelf().ExternalAddr = "192.0.2.32"
	t.Cleanup(func() { smf_context.GetSelf().ExternalAddr = bAddr })
	cause, seid, ies = c.HandleSessionReportRequestWithIEs(request, peer)
	require.Equal(t, ie.CauseRedirectionRequested, cause)
	require.Equal(t, old.RemoteSEID, seid)
	require.Len(t, ies, 1)
	redirect, err := ies[0].AlternativeSMFIPAddress()
	require.NoError(t, err)
	require.True(t, redirect.IPv4Address.Equal(cp.IPv4Address))
}

func TestMongoReroutedReportUsesUPFAndCompleteCPFSEID(t *testing.T) {
	p := &Processor{takeoverSet: "test.smfset.example.org"}
	connectOwnershipTestStore(t, p)
	store := p.smContextStore.(*mongoSMContextStore)
	const upf, otherUPF = "192.0.2.2", "192.0.2.3"
	cpA, cpB := net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.11")
	add := func(ip net.IP, seid uint64) smf_context.SMContextSnapshot {
		id, operation := uuid.New(), uuid.NewString()
		ownership := smContextOwnership{ownerID: p.sessionOwnerID, generation: 1, operation: operation}
		_, err := store.collection.InsertOne(t.Context(), smContextDocument{
			Ref: id.String(), Version: smContextSchemaVersion, Payload: []byte("{}"), TakeoverSet: p.takeoverSet,
			OwnerID: ownership.ownerID, Generation: ownership.generation, Operation: ownership.operation,
		})
		require.NoError(t, err)
		t.Cleanup(func() { deleteMongoTestSMContext(t, p, id.String()) })
		snapshot := smf_context.SMContextSnapshot{Ref: id.URN(), PFCPSessions: map[string]smf_context.PFCPSessionSnapshot{
			upf: {LocalSEID: seid, RemoteSEID: 1, CPAddress: ip},
		}}
		require.NoError(t, store.save(t.Context(), snapshot, ownership))
		return snapshot
	}
	a, b := add(cpA, 10), add(cpB, 10)
	for _, tc := range []struct {
		ip   net.IP
		want string
	}{{cpA, a.Ref}, {cpB, b.Ref}} {
		doc, err := store.findReportContext(p.takeoverSet, []string{reportIdentityKey(upf, tc.ip, 10)})
		require.NoError(t, err)
		got, err := doc.snapshot(doc.Ref)
		require.NoError(t, err)
		require.Equal(t, tc.want, got.Ref)
	}
	for _, key := range []string{reportIdentityKey(otherUPF, cpA, 10), reportIdentityKey(upf, cpA, 11)} {
		_, err := store.findReportContext(p.takeoverSet, []string{key})
		require.ErrorIs(t, err, ErrSMContextNotFound)
	}
	duplicate := add(cpA, 10)
	require.NotEqual(t, a.Ref, duplicate.Ref)
	_, err := store.findReportContext(p.takeoverSet, []string{reportIdentityKey(upf, cpA, 10)})
	require.ErrorContains(t, err, "multiple SM contexts")
}
