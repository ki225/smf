package processor

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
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

// eagerRoleApp lets a test demote the SMF Set member.
type eagerRoleApp struct {
	reportTakeoverTestApp
	active atomic.Bool
}

func (a *eagerRoleApp) SMFSetActive() bool { return a.active.Load() }

// eagerPFCPClient accepts every takeover Modification and records its target.
type eagerPFCPClient struct {
	fakeActivePFCPClient
	mu       sync.Mutex
	seids    []uint64
	onSend   func()
	attempts atomic.Int64
}

func (f *eagerPFCPClient) SendSessionModificationRequest(
	_ context.Context, request *message.SessionModificationRequest, _ *net.UDPAddr, localSEID uint64,
) (*message.SessionModificationResponse, error) {
	f.attempts.Add(1)
	f.mu.Lock()
	f.seids = append(f.seids, request.SEID())
	f.mu.Unlock()
	if f.onSend != nil {
		f.onSend()
	}
	return message.NewSessionModificationResponse(0, 0, localSEID, request.Sequence(), 0,
		ie.NewCause(ie.CauseRequestAccepted)), nil
}

type eagerTakeoverEnv struct {
	p      *Processor
	app    *eagerRoleApp
	pfcp   *eagerPFCPClient
	store  *mongoSMContextStore
	oldID  string
	refs   []string // URN
	remote map[string]uint64
}

// newEagerTakeoverEnv stores n recoverable sessions owned by a previous SMF
// that the new SMF Set leader has superseded.
func newEagerTakeoverEnv(t *testing.T, n int) *eagerTakeoverEnv {
	t.Helper()
	const upf, oldCP = "192.0.2.58", "192.0.2.10"
	set := "t" + strings.ReplaceAll(uuid.NewString()[:13], "-", "") + ".smfset.example.org"
	b := &Processor{takeoverSet: set}
	connectOwnershipTestStore(t, b)
	store := b.smContextStore.(*mongoSMContextStore)

	fixture := newModIndSplitTestEnv(t)
	fixture.pfcp.requests = make(chan *message.SessionModificationRequest, 4)
	sms := []*smf_context.SMContext{fixture.sm}
	for i := 1; i < n; i++ {
		sm := newModIndSplitSession(t, fmt.Sprintf("imsi-2089300000003%02d", i), int32(7+i), uint64(0x300+i))
		fixture.p.ActivateUPFSession(sm, nil)
		<-fixture.pfcp.requests
		sms = append(sms, sm)
	}
	upfRestart := time.Now().UTC().Truncate(time.Second)
	fixture.sm.SelectedUPF.UPF.SetRecoveryTimeStamp(upfRestart)
	var snapshots []smf_context.SMContextSnapshot
	for _, sm := range sms {
		sm.UpCnxState = models.Smf_PDUSess_UpCnxState_ACTIVATED
		snapshot := sm.SnapshotForRecovery()
		require.NotNil(t, snapshot.Recovery)
		old := snapshot.PFCPSessions[upf]
		old.CPAddress = net.ParseIP(oldCP)
		snapshot.PFCPSessions[upf] = old
		smf_context.RemoveSMContext(snapshot.Ref)
		snapshots = append(snapshots, snapshot)
	}

	src := factory.SmfConfig
	config := &factory.Config{Info: src.Info, Logger: src.Logger}
	configuration := *src.Configuration
	config.Configuration = &configuration
	pfcpConfig := *configuration.PFCP
	pfcpConfig.AssociationMode, pfcpConfig.SMFSetID = "sset", set
	configuration.PFCP = &pfcpConfig
	configuration.SNssaiInfo = []*factory.SnssaiInfoItem{{
		SNssai: snapshots[0].SNSSAI, DnnInfos: []*factory.SnssaiDnnInfoItem{{Dnn: snapshots[0].DNN}},
	}}
	require.NoError(t, smf_context.InitSmfContext(config))
	up := smf_context.GetUserPlaneInformation().UPFs[snapshots[0].SelectedUPF].UPF
	up.EstablishAssociation(t.Context())
	t.Cleanup(up.CancelAssociation)
	up.SetRecoveryTimeStamp(upfRestart)

	env := &eagerTakeoverEnv{p: b, store: store, oldID: uuid.NewString(), remote: map[string]uint64{},
		pfcp: &eagerPFCPClient{}}
	env.app = &eagerRoleApp{reportTakeoverTestApp: reportTakeoverTestApp{
		ProcessorSmf: fixture.p.ProcessorSmf, config: config}}
	env.app.active.Store(true)
	b.ProcessorSmf = env.app
	b.SetActivePFCPClient(env.pfcp)

	for _, snapshot := range snapshots {
		ref := uuid.MustParse(snapshot.Ref).String()
		ownership := smContextOwnership{ownerID: env.oldID, generation: 1, operation: uuid.NewString()}
		_, err := store.collection.InsertOne(t.Context(), smContextDocument{
			Ref: ref, Version: smContextSchemaVersion, Payload: []byte("{}"), TakeoverSet: set,
			OwnerID: env.oldID, Generation: 1, Operation: ownership.operation,
		})
		require.NoError(t, err)
		t.Cleanup(func() { deleteMongoTestSMContext(t, b, ref) })
		require.NoError(t, store.save(t.Context(), snapshot, ownership))
		_, err = store.collection.UpdateOne(t.Context(), ownership.filter(ref), bson.M{"$unset": bson.M{"operation": ""}})
		require.NoError(t, err)
		env.refs = append(env.refs, snapshot.Ref)
		env.remote[snapshot.Ref] = snapshot.PFCPSessions[upf].RemoteSEID
	}
	for _, owner := range []string{env.oldID, b.sessionOwnerID} {
		_, err := store.takeoverOwners().InsertOne(t.Context(), bson.M{"_id": owner, "set": set, "seen": time.Now()})
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := store.takeoverOwners().DeleteMany(context.Background(),
			bson.M{"_id": bson.M{"$in": []string{env.oldID, b.sessionOwnerID}}})
		require.NoError(t, err)
	})
	require.NoError(t, b.SupersedeSMContextOwners(t.Context()))
	return env
}

func (e *eagerTakeoverEnv) requireOwner(t *testing.T, ref string, id string, generation int64) {
	t.Helper()
	owner, err := e.p.ReadSMContextOwner(t.Context(), ref)
	require.NoError(t, err)
	require.Equal(t, SMContextOwner{ID: id, Generation: generation}, owner, ref)
}

func (e *eagerTakeoverEnv) requireOneModificationEach(t *testing.T) {
	t.Helper()
	e.pfcp.mu.Lock()
	defer e.pfcp.mu.Unlock()
	counts := map[uint64]int{}
	for _, seid := range e.pfcp.seids {
		counts[seid]++
	}
	require.Len(t, e.pfcp.seids, len(e.refs))
	for _, ref := range e.refs {
		require.Equal(t, 1, counts[e.remote[ref]], "PFCP Session Modification count for %s", ref)
	}
}

func TestMongoEagerTakeoverRestoresAllSessions(t *testing.T) {
	env := newEagerTakeoverEnv(t, 5)
	env.p.RunEagerTakeover(t.Context(), 3)
	for _, ref := range env.refs {
		env.requireOwner(t, ref, env.p.sessionOwnerID, 2)
		require.NotNil(t, smf_context.GetSMContextByRef(ref))
	}
	env.requireOneModificationEach(t)

	// A second pass finds nothing left to take over.
	env.p.RunEagerTakeover(t.Context(), 3)
	env.requireOneModificationEach(t)
}

func TestMongoEagerTakeoverWithConcurrentLazyRestoreTakesOverOnce(t *testing.T) {
	env := newEagerTakeoverEnv(t, 4)
	var wg sync.WaitGroup
	for range 4 {
		for _, ref := range env.refs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sm, err := env.p.lookupOrTakeoverSMContext(strings.TrimPrefix(ref, "urn:uuid:"))
				require.NoError(t, err)
				require.NotNil(t, sm)
			}()
		}
	}
	env.p.RunEagerTakeover(t.Context(), 4)
	wg.Wait()
	for _, ref := range env.refs {
		env.requireOwner(t, ref, env.p.sessionOwnerID, 2)
	}
	env.requireOneModificationEach(t)
}

func TestMongoEagerTakeoverStopsAfterDemotion(t *testing.T) {
	t.Run("before start", func(t *testing.T) {
		env := newEagerTakeoverEnv(t, 3)
		env.app.active.Store(false)
		env.p.RunEagerTakeover(t.Context(), 2)
		require.Zero(t, env.pfcp.attempts.Load())
		for _, ref := range env.refs {
			env.requireOwner(t, ref, env.oldID, 1)
		}
	})
	t.Run("during loop", func(t *testing.T) {
		env := newEagerTakeoverEnv(t, 4)
		env.pfcp.onSend = func() { env.app.active.Store(false) }
		started := time.Now()
		env.p.RunEagerTakeover(t.Context(), 1)
		require.Less(t, time.Since(started), 3*time.Second)
		require.EqualValues(t, 1, env.pfcp.attempts.Load(), "no takeover starts after demotion")
		claimed, untouched := 0, 0
		for _, ref := range env.refs {
			owner, err := env.p.ReadSMContextOwner(t.Context(), ref)
			require.NoError(t, err)
			if owner.ID == env.oldID {
				untouched++
				require.EqualValues(t, 1, owner.Generation)
				continue
			}
			// The in-flight claim stays with the existing pending-takeover mechanism.
			claimed++
			_, pending := env.p.pendingTakeovers.Load(ref)
			require.True(t, pending)
		}
		require.Equal(t, 1, claimed)
		require.Equal(t, len(env.refs)-1, untouched)

		// After regaining the role, the lazy path completes the pending claim.
		env.app.active.Store(true)
		env.pfcp.onSend = nil
		for _, ref := range env.refs {
			_, err := env.p.lookupOrTakeoverSMContext(ref)
			require.NoError(t, err)
		}
	})
}

func TestMongoEagerTakeoverIsNoOpWithoutSet(t *testing.T) {
	p := &Processor{}
	connectOwnershipTestStore(t, p)
	p.RunEagerTakeover(t.Context(), 4)
	(&Processor{}).RunEagerTakeover(t.Context(), 4)
}

// A CAS conflict on one session while still the leader must not stop the
// pass. The session is re-read and taken over at the next generation.
func TestMongoEagerTakeoverRereadsSessionAfterConcurrentChange(t *testing.T) {
	env := newEagerTakeoverEnv(t, 3)
	stale := env.refs[0]
	id := uuid.MustParse(stale).String()
	work, err := env.p.prepareSMContextTakeover(env.store, id, "", nil)
	require.NoError(t, err)
	env.p.pendingTakeovers.Store(stale, work)
	// The previous owner changed the session after the read above.
	_, err = env.store.collection.UpdateOne(t.Context(), bson.M{"_id": id}, bson.M{"$set": bson.M{"generation": 2}})
	require.NoError(t, err)

	env.p.RunEagerTakeover(t.Context(), 1)
	env.requireOwner(t, stale, env.p.sessionOwnerID, 3)
	for _, ref := range env.refs[1:] {
		env.requireOwner(t, ref, env.p.sessionOwnerID, 2)
	}
	env.requireOneModificationEach(t)
}

// Sessions that cannot become recoverable during this loop are counted at
// once instead of holding a worker until the owner expiry.
func TestMongoEagerTakeoverDoesNotWaitForUnrecoverableSessions(t *testing.T) {
	env := newEagerTakeoverEnv(t, 4)
	busy := env.refs[:2]
	for _, ref := range busy {
		// An operation outside the takeover phases cannot be resumed by a peer.
		_, err := env.store.collection.UpdateOne(t.Context(), bson.M{"_id": uuid.MustParse(ref).String()},
			bson.M{"$set": bson.M{"operation": uuid.NewString()}})
		require.NoError(t, err)
	}
	started := time.Now()
	env.p.RunEagerTakeover(t.Context(), 1)
	require.Less(t, time.Since(started), 2*time.Second)
	for _, ref := range busy {
		owner, err := env.p.ReadSMContextOwner(t.Context(), ref)
		require.NoError(t, err)
		require.Equal(t, SMContextOwner{ID: env.oldID, Generation: 1, Busy: true}, owner)
	}
	for _, ref := range env.refs[2:] {
		env.requireOwner(t, ref, env.p.sessionOwnerID, 2)
	}
}

// A session whose owner is still live is deferred, not retried in place, and
// is taken over by a later pass once that owner becomes unavailable.
func TestMongoEagerTakeoverRetriesLiveOwnerInLaterPass(t *testing.T) {
	env := newEagerTakeoverEnv(t, 3)
	live, liveID := env.refs[0], uuid.NewString()
	owners := env.store.takeoverOwners()
	_, err := owners.InsertOne(t.Context(), bson.M{"_id": liveID, "set": env.p.takeoverSet, "seen": time.Now()})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := owners.DeleteOne(context.Background(), bson.M{"_id": liveID})
		require.NoError(t, err)
	})
	_, err = env.store.collection.UpdateOne(t.Context(), bson.M{"_id": uuid.MustParse(live).String()},
		bson.M{"$set": bson.M{"ownerId": liveID}})
	require.NoError(t, err)
	var others atomic.Int64
	env.pfcp.onSend = func() { others.Add(1) }
	go func() {
		time.Sleep(400 * time.Millisecond)
		// The other sessions were restored in the first pass, before this.
		require.EqualValues(t, 2, others.Load())
		_, err := owners.UpdateOne(context.Background(), bson.M{"_id": liveID},
			bson.M{"$set": bson.M{"seen": time.Now().Add(-time.Minute)}})
		require.NoError(t, err)
	}()

	started := time.Now()
	env.p.RunEagerTakeover(t.Context(), 2)
	require.Less(t, time.Since(started), 3*time.Second)
	for _, ref := range env.refs {
		env.requireOwner(t, ref, env.p.sessionOwnerID, 2)
	}
	env.requireOneModificationEach(t)
}
