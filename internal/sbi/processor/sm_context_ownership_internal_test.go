package processor

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"go.mongodb.org/mongo-driver/v2/bson"

	ngapie "github.com/free5gc/ngap/ie"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/smf/internal/pfcp/pfcptype"
)

func connectOwnershipTestStore(t *testing.T, p *Processor) {
	t.Helper()
	uri := os.Getenv("SMF_TEST_MONGODB_URI")
	if uri == "" {
		t.Skip("set SMF_TEST_MONGODB_URI to run with MongoDB")
	}
	closeStore, err := p.ConnectSMContextStore(t.Context(), uri, testSMContextMongoDatabase)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, closeStore()) })
}

func TestMongoSMContextOwnershipFencesStaleOperations(t *testing.T) {
	e := newReleasedTestEnv(t)
	connectOwnershipTestStore(t, e.p)
	first, second := &Processor{}, &Processor{}
	connectOwnershipTestStore(t, first)
	connectOwnershipTestStore(t, second)
	sm := e.sm
	ref := sm.Ref
	require.Same(t, sm, smf_context.GetSMContextByRef(strings.TrimPrefix(ref, "urn:uuid:")))
	t.Cleanup(func() { deleteMongoTestSMContext(t, e.p, ref) })
	sm.PDUAddress = net.ParseIP("10.60.0.10")
	clear(sm.PFCPContext)
	sm.AllocateLocalSEIDForDataPath(sm.Tunnel.DataPathPool[1])
	pfcpSession := sm.PFCPContext["192.0.2.62"]
	pfcpSession.RemoteSEID = 200

	require.NoError(t, e.p.createSMContextSnapshot(sm))
	old := e.p.sessionOwnership(sm)
	require.Equal(t, int64(1), old.generation)
	owner, err := first.ReadSMContextOwner(t.Context(), ref)
	require.NoError(t, err)
	require.Equal(t, SMContextOwner{ID: e.p.sessionOwnerID, Generation: 1, Busy: true}, owner)
	_, err = first.AcquireSMContextOwnership(t.Context(), ref, owner.Generation)
	require.ErrorIs(t, err, ErrSMContextOwnershipLost, "an in-flight procedure must block takeover")
	require.NoError(t, e.p.finishSessionOperation(sm))

	type claim struct {
		p          *Processor
		generation int64
		err        error
	}
	start, results := make(chan struct{}), make(chan claim, 2)
	for _, contender := range []*Processor{first, second} {
		go func() {
			<-start
			generation, err := contender.AcquireSMContextOwnership(t.Context(), ref, owner.Generation)
			results <- claim{contender, generation, err}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	require.NoError(t, winner.err)
	require.Equal(t, int64(2), winner.generation)
	require.ErrorIs(t, loser.err, ErrSMContextOwnershipLost)

	update := e.update(t, releasedTestSetupResponse(t))
	require.Equal(t, http.StatusNotFound, update.Code, update.Body.String())
	requireUpdateOwnershipError(t, update, http.StatusNotFound, CONTEXT_NOT_FOUND)
	deactivate := e.update(t, releasedTestUpCnxState(models.Smf_PDUSess_UpCnxState_DEACTIVATED))
	requireUpdateOwnershipError(t, deactivate, http.StatusNotFound, CONTEXT_NOT_FOUND)
	var deactivationError models.Smf_PDUSess_SmContextUpdateError
	require.NoError(t, json.Unmarshal(deactivate.Body.Bytes(), &deactivationError))
	require.Equal(t, models.Smf_PDUSess_UpCnxState_ACTIVATED, deactivationError.UpCnxState)
	release := releaseResponseRequest(t, e.p, sm, chargingAMFRelease)
	require.Equal(t, http.StatusNotFound, release.Code, release.Body.String())
	require.ErrorIs(t, e.p.HandlePDUSessionSMContextLocalRelease(sm,
		&models.Smf_PDUSess_SmContextCreateData{}), ErrSMContextOwnershipLost)
	report := message.NewSessionReportRequest(0, 0, pfcpSession.LocalSEID, 1, 0, ie.NewReportType(0, 0, 0, 1))
	cause, seid := e.p.HandleSessionReportRequest(report, nil)
	require.Equal(t, ie.CauseSessionContextNotFound, cause)
	require.Zero(t, seid)
	require.Empty(t, e.pfcp.requests)
	require.Equal(t, uint64(200), pfcpSession.RemoteSEID)

	// The winner's live context would be restored by the takeover procedure.
	// Here both processors share a test process, so attach the winning token to
	// the fixture after checking the old owner's live handlers.
	sm.OwnershipGeneration = winner.generation
	sm.OwnershipOperation = ""
	require.NoError(t, winner.p.beginSessionOperation(sm))
	sm.PDUAddress = net.ParseIP("10.60.0.11")
	require.NoError(t, winner.p.saveSMContext(sm))
	stale := sm.Snapshot()
	stale.UEIP = net.ParseIP("10.60.0.12")
	require.ErrorIs(t, e.p.smContextStore.save(t.Context(), stale, old), ErrSMContextOwnershipLost)
	require.ErrorIs(t, e.p.smContextStore.delete(t.Context(), ref, old), ErrSMContextOwnershipLost)
	require.NoError(t, winner.p.finishSessionOperation(sm))
	current, err := winner.p.LoadSMContextSnapshot(t.Context(), ref)
	require.NoError(t, err)
	require.Equal(t, "10.60.0.11", current.UEIP.String())
	owner, err = winner.p.ReadSMContextOwner(t.Context(), ref)
	require.NoError(t, err)
	require.Equal(t, SMContextOwner{ID: winner.p.sessionOwnerID, Generation: 2}, owner)
}

func requireUpdateOwnershipError(t *testing.T, response *httptest.ResponseRecorder, status int, cause string) {
	t.Helper()
	require.Equal(t, status, response.Code, response.Body.String())
	require.Contains(t, response.Header().Get("Content-Type"), "application/json")
	var body models.Smf_PDUSess_SmContextUpdateError
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	require.NotNil(t, body.Error)
	require.EqualValues(t, status, body.Error.Status)
	require.Equal(t, cause, body.Error.Cause)
}

func TestMongoUpdateReservationFailureUsesSMContextUpdateError(t *testing.T) {
	e := newReleasedTestEnv(t)
	uri := os.Getenv("SMF_TEST_MONGODB_URI")
	if uri == "" {
		t.Skip("set SMF_TEST_MONGODB_URI to run with MongoDB")
	}
	closeStore, err := e.p.ConnectSMContextStore(t.Context(), uri, testSMContextMongoDatabase)
	require.NoError(t, err)
	require.NoError(t, closeStore())
	e.sm.OwnershipGeneration = 1

	for _, tc := range []struct {
		name      string
		requested models.Smf_PDUSess_UpCnxState
		current   models.Smf_PDUSess_UpCnxState
		expected  models.Smf_PDUSess_UpCnxState
	}{
		{"activate", models.Smf_PDUSess_UpCnxState_ACTIVATING,
			models.Smf_PDUSess_UpCnxState_ACTIVATED, models.Smf_PDUSess_UpCnxState_DEACTIVATED},
		{"deactivate active connection", models.Smf_PDUSess_UpCnxState_DEACTIVATED,
			models.Smf_PDUSess_UpCnxState_ACTIVATED, models.Smf_PDUSess_UpCnxState_ACTIVATED},
		{"deactivate inactive connection", models.Smf_PDUSess_UpCnxState_DEACTIVATED,
			models.Smf_PDUSess_UpCnxState_DEACTIVATED, models.Smf_PDUSess_UpCnxState_DEACTIVATED},
		{"deactivate before activation", models.Smf_PDUSess_UpCnxState_DEACTIVATED,
			"", models.Smf_PDUSess_UpCnxState_DEACTIVATED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e.sm.UpCnxState = tc.current
			response := e.update(t, releasedTestUpCnxState(tc.requested))
			requireUpdateOwnershipError(t, response, http.StatusInternalServerError, "SYSTEM_FAILURE")
			var result models.Smf_PDUSess_SmContextUpdateError
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
			require.Equal(t, tc.expected, result.UpCnxState)
			require.Equal(t, tc.current, e.sm.UpCnxState)
			require.Empty(t, e.pfcp.requests)
		})
	}
}

func TestMongoAssociationLossInvalidatesLocalPFCPIdentifiersWhenStoreIsDown(t *testing.T) {
	e := newReleasedTestEnv(t)
	observer := &Processor{}
	connectOwnershipTestStore(t, observer)
	closeStore, err := e.p.ConnectSMContextStore(t.Context(), os.Getenv("SMF_TEST_MONGODB_URI"),
		testSMContextMongoDatabase)
	require.NoError(t, err)
	ref := e.sm.Ref
	t.Cleanup(func() { deleteMongoTestSMContext(t, observer, ref) })
	upf := e.sm.Tunnel.DataPathPool[1].FirstDPNode.UPF
	upfIP := upf.NodeID.String()
	session := e.sm.PFCPContext[upfIP]
	session.NodeID = upf.NodeID
	session.RemoteSEID = 200
	session.TrafficEndpointCreated(smf_context.UplinkChooseID, &pfcptype.FTEID{})

	const unrelatedIP = "192.0.2.63"
	e.sm.PFCPContext[unrelatedIP] = &smf_context.PFCPSessionContext{
		NodeID:     pfcptype.NodeID{NodeIdType: pfcptype.NodeIdTypeIpv4Address, IP: net.ParseIP(unrelatedIP)},
		RemoteSEID: 300,
	}
	require.NoError(t, e.p.createSMContextSnapshot(e.sm))
	require.NoError(t, e.p.finishSessionOperation(e.sm))
	require.NoError(t, closeStore())
	upf.CancelAssociation()

	e.p.ReleaseAllResourcesOfUPF(upf)
	upf.EstablishAssociation(t.Context())

	require.NoError(t, upf.IsAssociated())
	require.Equal(t, uint64(1), session.LocalSEID)
	require.Zero(t, session.RemoteSEID)
	require.False(t, session.HasTrafficEndpoint(smf_context.UplinkChooseID))
	require.Nil(t, e.sm.ChosenFTEID(upf, smf_context.UplinkChooseID))
	require.Equal(t, uint64(300), e.sm.PFCPContext[unrelatedIP].RemoteSEID)
	require.Same(t, e.sm, smf_context.GetSMContextByRef(ref))
	require.Equal(t, smf_context.Active, e.sm.State())
	require.Empty(t, e.pfcp.requests)
	snapshot, err := observer.LoadSMContextSnapshot(t.Context(), ref)
	require.NoError(t, err)
	require.Equal(t, uint64(200), snapshot.PFCPSessions[upfIP].RemoteSEID)
}

func TestMongoUpdateReservationFailureReturnsMobilityUnsuccessfulTransfer(t *testing.T) {
	e := newReleasedTestEnv(t)
	connectOwnershipTestStore(t, e.p)
	owner := &Processor{}
	connectOwnershipTestStore(t, owner)
	ref := e.sm.Ref
	t.Cleanup(func() { deleteMongoTestSMContext(t, e.p, ref) })
	require.NoError(t, e.p.createSMContextSnapshot(e.sm))
	require.NoError(t, e.p.finishSessionOperation(e.sm))
	_, err := owner.AcquireSMContextOwnership(t.Context(), ref, 1)
	require.NoError(t, err)

	unavailable := &Processor{}
	closeStore, err := unavailable.ConnectSMContextStore(t.Context(), os.Getenv("SMF_TEST_MONGODB_URI"),
		testSMContextMongoDatabase)
	require.NoError(t, err)
	require.NoError(t, closeStore())
	e.sm.HoState = models.Smf_PDUSess_HoState_PREPARED

	for _, failure := range []struct {
		name   string
		p      *Processor
		status int
		cause  string
	}{
		{"stale owner", e.p, http.StatusNotFound, CONTEXT_NOT_FOUND},
		{"store unavailable", unavailable, http.StatusInternalServerError, "SYSTEM_FAILURE"},
	} {
		t.Run(failure.name, func(t *testing.T) {
			for _, mobility := range []struct {
				name         string
				input        models.Smf_PDUSess_SmContextUpdateData
				expectedType models.Smf_PDUSess_N2SmInfoType
			}{
				{"Xn Path Switch", models.Smf_PDUSess_SmContextUpdateData{
					N2SmInfoType: models.Smf_PDUSess_N2SmInfoType_PATH_SWITCH_REQ,
				}, models.Smf_PDUSess_N2SmInfoType_PATH_SWITCH_REQ_FAIL},
				{"N2 Handover Preparing", models.Smf_PDUSess_SmContextUpdateData{
					HoState:      models.Smf_PDUSess_HoState_PREPARING,
					N2SmInfoType: models.Smf_PDUSess_N2SmInfoType_HANDOVER_REQUIRED,
				}, models.Smf_PDUSess_N2SmInfoType_HANDOVER_PREP_FAIL},
				{"N2 Handover Prepared", models.Smf_PDUSess_SmContextUpdateData{
					HoState:      models.Smf_PDUSess_HoState_PREPARED,
					N2SmInfoType: models.Smf_PDUSess_N2SmInfoType_HANDOVER_REQ_ACK,
				}, models.Smf_PDUSess_N2SmInfoType_HANDOVER_PREP_FAIL},
			} {
				t.Run(mobility.name, func(t *testing.T) {
					rec := httptest.NewRecorder()
					c, _ := gin.CreateTestContext(rec)
					c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
					failure.p.HandlePDUSessionSMContextUpdate(c, models.UpdateSmContextRequestBody{
						JsonData: &mobility.input,
					}, ref)

					require.Equal(t, failure.status, rec.Code, rec.Body.String())
					contentType := rec.Header().Get("Content-Type")
					require.Contains(t, contentType, "multipart/related")
					var response models.UpdateSmContextResponse400
					require.NoError(t, openapi.Deserialize(&response, rec.Body.Bytes(), contentType))
					require.NotNil(t, response.JsonData)
					require.NotNil(t, response.JsonData.Error)
					require.EqualValues(t, failure.status, response.JsonData.Error.Status)
					require.Equal(t, failure.cause, response.JsonData.Error.Cause)
					require.Equal(t, mobility.expectedType, response.JsonData.N2SmInfoType)
					require.NotNil(t, response.JsonData.N2SmInfo)
					require.NotNil(t, response.BinaryDataN2SmInformation)
					require.Equal(t, response.JsonData.N2SmInfo.ContentId, response.BinaryDataN2SmInformation.ContentID)

					var cause *ngapie.Cause
					if mobility.expectedType == models.Smf_PDUSess_N2SmInfoType_PATH_SWITCH_REQ_FAIL {
						var transfer ngapie.PathSwitchRequestUnsuccessfulTransfer
						require.NoError(t, ngapie.UnmarshalBinary(response.BinaryDataN2SmInformation.Content, &transfer))
						cause = transfer.Cause
					} else {
						var transfer ngapie.HandoverPreparationUnsuccessfulTransfer
						require.NoError(t, ngapie.UnmarshalBinary(response.BinaryDataN2SmInformation.Content, &transfer))
						cause = transfer.Cause
					}
					require.NotNil(t, cause)
					require.Equal(t, &ngapie.CauseMisc{Value: ngapie.CauseMiscPresentUnspecified}, cause.Choice)
					require.Equal(t, models.Smf_PDUSess_HoState_PREPARED, e.sm.HoState)
					require.Equal(t, smf_context.Active, e.sm.State())
					require.Empty(t, e.pfcp.requests)
				})
			}
		})
	}
}

func TestMongoEventExposureReservesOwnershipThroughDownstreamCreate(t *testing.T) {
	p, contender := newEventExposureProcessor(t), &Processor{}
	connectOwnershipTestStore(t, p)
	connectOwnershipTestStore(t, contender)
	var ref string
	var downstreamCalls atomic.Int32
	claimErrors := make(chan error, 1)
	server := newUnencryptedHTTP2TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		downstreamCalls.Add(1)
		var request models.Upf_EvtExpos_CreateEventSubscription
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		_, err := contender.AcquireSMContextOwnership(r.Context(), ref, 1)
		claimErrors <- err
		location := "http://" + r.Host + "/nupf-ee/v1/ee-subscriptions/downstream-owner"
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", location)
		w.WriteHeader(http.StatusCreated)
		require.NoError(t, json.NewEncoder(w).Encode(models.Upf_EvtExpos_CreatedEventSubscription{
			Subscription: request.Subscription, SubscriptionId: location,
		}))
	}))
	sm := setupEventExposureSession(t, server.URL)
	ref = sm.Ref
	t.Cleanup(func() { deleteMongoTestSMContext(t, p, ref) })
	require.NoError(t, p.createSMContextSnapshot(sm))
	require.NoError(t, p.finishSessionOperation(sm))

	request := validEventExposureRequestForTest()
	result, problem := p.CreateEventExposureSubscription(t.Context(), request, true)
	require.Nil(t, problem)
	require.NotNil(t, result)
	require.ErrorIs(t, <-claimErrors, ErrSMContextOwnershipLost)
	require.Nil(t, p.DeleteEventExposureSubscription(t.Context(), result.Response.SubId))

	_, err := contender.AcquireSMContextOwnership(t.Context(), ref, 1)
	require.NoError(t, err)
	result, problem = p.CreateEventExposureSubscription(t.Context(), request, true)
	require.Nil(t, result)
	require.NotNil(t, problem)
	require.Equal(t, http.StatusNotFound, problem.Status)
	require.EqualValues(t, 1, downstreamCalls.Load())
}

func TestMongoDuplicateReleaseNotifiesOldAMFBeforeOwnershipIsRemoved(t *testing.T) {
	e := newReleasedTestEnv(t)
	connectOwnershipTestStore(t, e.p)
	observer := &Processor{}
	connectOwnershipTestStore(t, observer)
	ref := e.sm.Ref
	t.Cleanup(func() { deleteMongoTestSMContext(t, e.p, ref) })
	var notifications atomic.Int32
	server := newUnencryptedHTTP2TestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/old-amf", r.URL.Path)
		var notification models.Smf_PDUSess_SmContextStatusNotification
		require.NoError(t, json.NewDecoder(r.Body).Decode(&notification))
		require.NotNil(t, notification.StatusInfo)
		require.Equal(t, models.Smf_PDUSess_ResourceStatus_RELEASED, notification.StatusInfo.ResourceStatus)
		var record smContextDocument
		collection := observer.smContextStore.(*mongoSMContextStore).collection
		filter := bson.M{"_id": strings.TrimPrefix(ref, "urn:uuid:")}
		require.NoError(t, collection.FindOne(r.Context(), filter).Decode(&record))
		require.NotEmpty(t, record.Operation)
		require.Equal(t, e.p.sessionOwnerID, record.OwnerID)
		require.Empty(t, record.Payload, "a replacement must not be able to claim the released snapshot")
		notifications.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	e.sm.SmStatusNotifyUri = server.URL + "/old-amf"
	require.NoError(t, e.p.createSMContextSnapshot(e.sm))
	require.NoError(t, e.p.finishSessionOperation(e.sm))
	e.release()

	require.NoError(t, e.p.HandlePDUSessionSMContextLocalRelease(e.sm, &models.Smf_PDUSess_SmContextCreateData{
		SmContextStatusUri: server.URL + "/new-amf",
	}))

	require.True(t, releasedTestRemoved(ref))
	require.EqualValues(t, 1, notifications.Load())
	_, err := observer.ReadSMContextOwner(t.Context(), ref)
	require.ErrorIs(t, err, ErrSMContextNotFound)
}

func TestMongoSMContextOwnershipClaimsLegacySnapshot(t *testing.T) {
	e := newReleasedTestEnv(t)
	connectOwnershipTestStore(t, e.p)
	ref := e.sm.Ref
	t.Cleanup(func() { deleteMongoTestSMContext(t, e.p, ref) })
	require.NoError(t, e.p.createSMContextSnapshot(e.sm))
	require.NoError(t, e.p.finishSessionOperation(e.sm))
	store := e.p.smContextStore.(*mongoSMContextStore)
	_, err := store.collection.UpdateOne(context.Background(), bson.M{"_id": strings.TrimPrefix(ref, "urn:uuid:")},
		bson.M{"$unset": bson.M{"ownerId": "", "generation": ""}})
	require.NoError(t, err)
	owner, err := e.p.ReadSMContextOwner(t.Context(), ref)
	require.NoError(t, err)
	require.Zero(t, owner.Generation)
	generation, err := e.p.AcquireSMContextOwnership(t.Context(), ref, owner.Generation)
	require.NoError(t, err)
	require.Equal(t, int64(1), generation)
	_, err = e.p.AcquireSMContextOwnership(t.Context(), ref, 0)
	require.ErrorIs(t, err, ErrSMContextOwnershipLost)
}
