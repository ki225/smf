package processor

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	pfcpMessage "github.com/wmnsk/go-pfcp/message"
	"go.mongodb.org/mongo-driver/v2/bson"

	nasie "github.com/free5gc/nas/ie"
	"github.com/free5gc/nas/message"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	smf_context "github.com/free5gc/smf/internal/context"
)

const testSMContextMongoDatabase = "smf_context_integration"

type failingSMContextStore struct {
	smContextStore
	failDelete bool
}

func (failingSMContextStore) save(context.Context, smf_context.SMContextSnapshot, smContextOwnership) error {
	return errors.New("MongoDB unavailable")
}

func (s failingSMContextStore) delete(context.Context, string, smContextOwnership) error {
	if s.failDelete {
		return errors.New("MongoDB unavailable")
	}
	return nil
}

func TestInitialSMContextWriteFailureReturnsEstablishmentReject(t *testing.T) {
	e := newReleasedTestEnv(t)
	clear(e.sm.PFCPContext)
	e.sm.SetState(smf_context.ActivePending)
	e.sm.Pti = 3
	e.p.smContextStore = failingSMContextStore{}
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)

	e.sm.SMLock.Lock()
	saved := e.p.persistNewSMContext(c, e.sm)
	e.sm.SMLock.Unlock()

	require.False(t, saved)
	require.Equal(t, http.StatusInternalServerError, response.Code)
	contentType := response.Header().Get("Content-Type")
	require.Contains(t, contentType, "multipart/related")
	var body models.PostSmContextsResponse403
	require.NoError(t, openapi.Deserialize(&body, response.Body.Bytes(), contentType))
	require.NotNil(t, body.JsonData)
	require.NotNil(t, body.JsonData.Error)
	require.Equal(t, int32(http.StatusInternalServerError), body.JsonData.Error.Status)
	require.Equal(t, "SYSTEM_FAILURE", body.JsonData.Error.Cause)
	require.NotNil(t, body.JsonData.N1SmMsg)
	require.NotNil(t, body.BinaryDataN1SmMessage)
	require.Equal(t, body.JsonData.N1SmMsg.ContentId, body.BinaryDataN1SmMessage.ContentID)
	nas, err := message.ParseGSM(body.BinaryDataN1SmMessage.Content)
	require.NoError(t, err)
	reject, ok := nas.(*message.PDUSessEstRej)
	require.True(t, ok, "N1 part is %T", nas)
	require.Equal(t, uint8(e.sm.PDUSessionID), reject.PDUSessId)
	require.Equal(t, uint8(3), reject.PTI)
	require.Equal(t, nasie.Cause5GSM_NwFailure, reject.Cause5GSM.Value)
	require.True(t, releasedTestRemoved(e.sm.Ref))
}

func TestActivationWriteFailureReturnsDeactivated(t *testing.T) {
	e, _ := newFTEIDTestEnv(t, nil, false)
	e.sm.UpCnxState = models.Smf_PDUSess_UpCnxState_DEACTIVATED
	e.sm.SetState(smf_context.Active)
	e.p.smContextStore = failingSMContextStore{}
	_, err := smf_context.BuildPDUSessionResourceSetupRequestTransfer(e.sm)
	require.NoError(t, err)
	response := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(response)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)

	e.p.HandlePDUSessionSMContextUpdate(c, releasedTestUpCnxState(models.Smf_PDUSess_UpCnxState_ACTIVATING), e.sm.Ref)

	require.Equal(t, http.StatusInternalServerError, response.Code)
	require.Contains(t, response.Header().Get("Content-Type"), "application/json")
	var body models.Smf_PDUSess_SmContextUpdateError
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	require.NotNil(t, body.Error)
	require.Equal(t, "SYSTEM_FAILURE", body.Error.Cause)
	require.Equal(t, models.Smf_PDUSess_UpCnxState_DEACTIVATED, body.UpCnxState)
	require.Equal(t, models.Smf_PDUSess_UpCnxState_DEACTIVATED, e.sm.UpCnxState)
	require.Equal(t, smf_context.Active, e.sm.State())
}

func TestSMContextUpdateReportsPersistenceFailure(t *testing.T) {
	e := newReleasedTestEnv(t)
	e.p.smContextStore = failingSMContextStore{}
	response := e.update(t, releasedTestSetupResponse(t))
	require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
	require.Contains(t, response.Header().Get("Content-Type"), "application/json")
	var body models.Smf_PDUSess_SmContextUpdateError
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	require.NotNil(t, body.Error)
	require.Equal(t, int32(http.StatusInternalServerError), body.Error.Status)
	require.Equal(t, "SYSTEM_FAILURE", body.Error.Cause)
}

func TestSMContextReleaseReportsPersistenceFailure(t *testing.T) {
	e := newReleasedTestEnv(t)
	e.release()
	e.sm.PersistenceAttempted = true
	e.p.smContextStore = failingSMContextStore{failDelete: true}
	response := releaseResponseRequest(t, e.p, e.sm, chargingAMFRelease)
	require.Equal(t, http.StatusInternalServerError, response.Code, response.Body.String())
	require.Equal(t, "application/problem+json", response.Header().Get("Content-Type"))
	var body models.ProblemDetails
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	require.Equal(t, int32(http.StatusInternalServerError), body.Status)
	require.Equal(t, "SYSTEM_FAILURE", body.Cause)
}

type recordingSMContextStore struct {
	smContextStore
	snapshot smf_context.SMContextSnapshot
	deleted  atomic.Bool
}

func (s *recordingSMContextStore) save(
	_ context.Context, snapshot smf_context.SMContextSnapshot, _ smContextOwnership,
) error {
	s.snapshot = snapshot
	return nil
}

func (s *recordingSMContextStore) delete(context.Context, string, smContextOwnership) error {
	s.deleted.Store(true)
	return nil
}

func TestUERequestedModificationPersistsUpdatedRules(t *testing.T) {
	pfcp := &ueQosModPFCPClient{cause: ie.CauseRequestAccepted}
	p, sm := newUEQosModTestSession(t, pfcp)
	store := &recordingSMContextStore{}
	p.smContextStore = store
	require.NoError(t, p.saveSMContext(sm))
	initialRules := len(store.snapshot.PFCPSessions[ueQosModTestUPF].Rules)

	status, _, _ := updateSMContextWithUEModification(t, p, sm, httptest.NewRecorder())

	require.Equal(t, http.StatusOK, status)
	require.Len(t, pfcp.sent(), 1)
	rules := store.snapshot.PFCPSessions[ueQosModTestUPF].Rules
	require.Greater(t, len(rules), initialRules)
	for _, pdr := range pfcp.sent()[0].CreatePDR {
		id, err := pdr.PDRID()
		require.NoError(t, err)
		require.Contains(t, rules, id)
	}
}

func TestLocalReleasePreservesSnapshotWhenPFCPDeletionFails(t *testing.T) {
	e := newReleasedTestEnv(t)
	clear(e.sm.PFCPContext)
	prepareReleaseResponseTest(t, e.p, e.sm)
	var attempts int
	e.p.SetActivePFCPClient(&fakeActivePFCPClient{deleteCtx: func(
		_ context.Context, _ *pfcpMessage.SessionDeletionRequest, _ *net.UDPAddr, localSEID uint64,
	) (*pfcpMessage.SessionDeletionResponse, error) {
		attempts++
		return pfcpMessage.NewSessionDeletionResponse(
			0, 0, localSEID, 0, 0, ie.NewCause(ie.CauseRequestRejected)), nil
	}})
	store := &recordingSMContextStore{}
	e.p.smContextStore = store
	require.NoError(t, e.p.saveSMContext(e.sm))

	require.NoError(t, e.p.HandlePDUSessionSMContextLocalRelease(e.sm, &models.Smf_PDUSess_SmContextCreateData{}))

	require.Positive(t, attempts)
	require.True(t, releasedTestRemoved(e.sm.Ref))
	require.False(t, store.deleted.Load())
	require.Equal(t, uint64(200), store.snapshot.PFCPSessions["192.0.2.122"].RemoteSEID)
}

func TestMongoSMContextLifecycle(t *testing.T) {
	uri := os.Getenv("SMF_TEST_MONGODB_URI")
	if uri == "" {
		t.Skip("set SMF_TEST_MONGODB_URI to run with MongoDB")
	}

	if refFile := os.Getenv("SMF_TEST_CONTEXT_REF_FILE"); refFile != "" {
		// In the writer process, use the normal Update handler with a test UPF.
		e := newReleasedTestEnv(t)
		e.sm.PDUAddress = net.ParseIP("10.60.0.8")
		e.sm.PFCPContext["192.0.2.62"].RemoteSEID = math.MaxUint64
		closeWriter, err := e.p.ConnectSMContextStore(t.Context(), uri, testSMContextMongoDatabase)
		require.NoError(t, err)
		defer func() { require.NoError(t, closeWriter()) }()

		e.sm.SetState(smf_context.ActivePending)
		require.NoError(t, os.WriteFile(refFile, []byte(e.sm.Ref), 0600))
		require.NoError(t, e.p.createSMContextSnapshot(e.sm))
		require.NoError(t, e.p.finishSessionOperation(e.sm))
		resp := e.update(t, releasedTestSetupResponse(t))
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		return
	}

	reader := &Processor{}
	closeReader, err := reader.ConnectSMContextStore(t.Context(), uri, testSMContextMongoDatabase)
	require.NoError(t, err)
	defer func() { require.NoError(t, closeReader()) }()

	refFile := filepath.Join(t.TempDir(), "ref")
	defer func() {
		if ref, err := os.ReadFile(refFile); err == nil {
			deleteMongoTestSMContext(t, reader, string(ref))
		}
	}()
	writer := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestMongoSMContextLifecycle$")
	writer.Env = append(os.Environ(), "SMF_TEST_CONTEXT_REF_FILE="+refFile)
	output, err := writer.CombinedOutput()
	require.NoError(t, err, "%s", output)

	ref, err := os.ReadFile(refFile)
	require.NoError(t, err)
	require.Nil(t, smf_context.GetSMContextByRef(string(ref)), "writer context leaked into reader memory")
	snapshot, err := reader.LoadSMContextSnapshot(t.Context(), strings.TrimPrefix(string(ref), "urn:uuid:"))
	require.NoError(t, err)
	require.Equal(t, string(ref), snapshot.Ref)
	require.Equal(t, "10.60.0.8", snapshot.UEIP.String())
	require.Equal(t, smf_context.Active, snapshot.State)
	require.Equal(t, uint32(0x42), snapshot.ANTEID)
	require.Equal(t, uint64(math.MaxUint64), snapshot.PFCPSessions["192.0.2.62"].RemoteSEID)

	released := newReleasedTestEnv(t)
	closeRelease, err := released.p.ConnectSMContextStore(t.Context(), uri, testSMContextMongoDatabase)
	require.NoError(t, err)
	defer func() { require.NoError(t, closeRelease()) }()
	require.NoError(t, released.p.createSMContextSnapshot(released.sm))
	require.NoError(t, released.p.finishSessionOperation(released.sm))
	defer func() {
		deleteMongoTestSMContext(t, reader, released.sm.Ref)
	}()
	released.release()
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", nil)
	released.p.HandlePDUSessionSMContextRelease(c, models.ReleaseSmContextRequestBody{
		JsonData: &models.Smf_PDUSess_SmContextReleaseData{},
	}, released.sm.Ref)
	c.Writer.WriteHeaderNow()
	require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	require.True(t, releasedTestRemoved(released.sm.Ref))
	_, err = reader.LoadSMContextSnapshot(t.Context(), released.sm.Ref)
	require.ErrorIs(t, err, ErrSMContextNotFound)

	disconnectedReader := &Processor{}
	unavailable, err := disconnectedReader.ConnectSMContextStore(t.Context(), uri, testSMContextMongoDatabase)
	require.NoError(t, err)
	require.NoError(t, unavailable())
	_, err = disconnectedReader.LoadSMContextSnapshot(t.Context(), string(ref))
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrSMContextNotFound)
}

func deleteMongoTestSMContext(t *testing.T, p *Processor, ref string) {
	t.Helper()
	collection := p.smContextStore.(*mongoSMContextStore).collection
	_, err := collection.DeleteOne(context.Background(), bson.M{"_id": strings.TrimPrefix(ref, "urn:uuid:")})
	require.NoError(t, err)
}
