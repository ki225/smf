package processor

import (
	"context"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/free5gc/openapi/models"
	smf_context "github.com/free5gc/smf/internal/context"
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
	require.Contains(t, update.Body.String(), "not owned by this SMF generation")
	release := releaseResponseRequest(t, e.p, sm, chargingAMFRelease)
	require.Equal(t, http.StatusNotFound, release.Code, release.Body.String())
	require.ErrorIs(t, e.p.HandlePDUSessionSMContextLocalRelease(sm,
		&models.Smf_PDUSess_SmContextCreateData{}), ErrSMContextOwnershipLost)
	report := message.NewSessionReportRequest(0, 0, pfcpSession.LocalSEID, 1, 0, ie.NewReportType(0, 0, 0, 1))
	cause, seid := e.p.HandleSessionReportRequest(report, nil)
	require.Equal(t, ie.CauseSessionContextNotFound, cause)
	require.Equal(t, uint64(200), seid)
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
