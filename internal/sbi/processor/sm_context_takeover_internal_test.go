package processor

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/wmnsk/go-pfcp/ie"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	smf_context "github.com/free5gc/smf/internal/context"
)

func TestMongoTakeoverClaimsExactSnapshot(t *testing.T) {
	a, b := &Processor{}, &Processor{}
	connectOwnershipTestStore(t, a)
	connectOwnershipTestStore(t, b)
	a.takeoverSet, b.takeoverSet = "test.smfset.example.org", "test.smfset.example.org"
	store := a.smContextStore.(*mongoSMContextStore)
	doc := smContextDocument{
		Ref: uuid.NewString(), Version: smContextSchemaVersion, OwnerID: uuid.NewString(),
		Generation: 1, Payload: []byte("initial snapshot"), TakeoverSet: a.takeoverSet,
	}
	_, err := store.collection.InsertOne(t.Context(), doc)
	require.NoError(t, err)
	t.Cleanup(func() { deleteMongoTestSMContext(t, a, doc.Ref) })
	claim := func() *pendingSMContextTakeover {
		return &pendingSMContextTakeover{
			sm:       &smf_context.SMContext{Ref: doc.Ref, OwnershipGeneration: doc.Generation + 1, OwnershipOperation: uuid.NewString()},
			previous: doc,
		}
	}
	stale := claim()
	doc.Payload = []byte("updated snapshot in the same generation")
	_, err = store.collection.UpdateOne(t.Context(), bson.M{"_id": doc.Ref}, bson.M{"$set": bson.M{"payload": doc.Payload}})
	require.NoError(t, err)
	require.ErrorIs(t, a.claimSMContextTakeover(store, stale), ErrSMContextOwnershipLost)

	type result struct {
		owner *Processor
		work  *pendingSMContextTakeover
		err   error
	}
	start, results := make(chan struct{}), make(chan result, 2)
	for _, contender := range []*Processor{a, b} {
		go func() {
			work := claim()
			<-start
			results <- result{contender, work, contender.claimSMContextTakeover(store, work)}
		}()
	}
	close(start)
	winner, loser := <-results, <-results
	if winner.err != nil {
		winner, loser = loser, winner
	}
	require.NoError(t, winner.err)
	require.ErrorIs(t, loser.err, ErrSMContextOwnershipLost)
	require.NoError(t, winner.owner.claimSMContextTakeover(store, winner.work), "retry the same claim after a lost response")
	owner, err := winner.owner.ReadSMContextOwner(t.Context(), doc.Ref)
	require.NoError(t, err)
	require.Equal(t, SMContextOwner{ID: winner.owner.sessionOwnerID, Generation: 2, Busy: true}, owner)
}

func TestMongoRejectedTakeoverReleasesReservation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause uint8
	}{
		{"missing session", ie.CauseSessionContextNotFound},
		{"takeover denied", ie.CauseRequestRejected},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, c := &Processor{takeoverSet: "test.smfset.example.org"}, &Processor{takeoverSet: "test.smfset.example.org"}
			connectOwnershipTestStore(t, b)
			connectOwnershipTestStore(t, c)
			store := b.smContextStore.(*mongoSMContextStore)
			ref := uuid.New()
			work := &pendingSMContextTakeover{
				sm:        &smf_context.SMContext{Ref: ref.URN(), OwnershipGeneration: 2, OwnershipOperation: uuid.NewString()},
				rejection: tc.cause,
			}
			discarded := false
			work.rollback = func() { discarded = true }
			b.pendingTakeovers.Store(work.sm.Ref, work)
			doc := smContextDocument{Ref: ref.String(), Version: smContextSchemaVersion,
				OwnerID: b.sessionOwnerID, Generation: 2, Operation: work.sm.OwnershipOperation,
				Payload: []byte("snapshot"), TakeoverSet: b.takeoverSet}
			_, err := store.collection.InsertOne(t.Context(), doc)
			require.NoError(t, err)
			t.Cleanup(func() { deleteMongoTestSMContext(t, b, ref.String()) })
			err = b.finishRejectedTakeover(store, work)
			require.True(t, discarded)
			_, pending := b.pendingTakeovers.Load(work.sm.Ref)
			require.False(t, pending)
			if tc.cause == ie.CauseSessionContextNotFound {
				require.ErrorIs(t, err, ErrSMContextNotFound)
				_, err = b.ReadSMContextOwner(t.Context(), work.sm.Ref)
				require.ErrorIs(t, err, ErrSMContextNotFound)
				return
			}
			require.Error(t, err)
			owner, err := b.ReadSMContextOwner(t.Context(), work.sm.Ref)
			require.NoError(t, err)
			require.Equal(t, SMContextOwner{Generation: 2}, owner)
			doc.OwnerID, doc.Operation = "", ""
			require.NoError(t, c.claimSMContextTakeover(store, &pendingSMContextTakeover{
				previous: doc,
				sm:       &smf_context.SMContext{Ref: work.sm.Ref, OwnershipGeneration: 3, OwnershipOperation: uuid.NewString()},
			}))
		})
	}
}

func TestMongoInterruptedTakeoverClaims(t *testing.T) {
	const set, enterprise = "test.smfset.example.org", uint16(32473)
	for _, tc := range []struct {
		name     string
		phase    string
		priorPEN uint16
		nextPEN  uint16
		allowed  bool
	}{
		{"crash before send", takeoverPrepared, 0, 0, true},
		{"crash after possible fenced send", takeoverSending, enterprise, enterprise, true},
		{"inherited possible send", takeoverPrepared, enterprise, enterprise, true},
		{"legacy send cannot be fenced", takeoverSending, 0, enterprise, false},
		{"unknown fence", takeoverSending, enterprise, enterprise + 1, false},
		{"ordinary SBI operation", "", 0, enterprise, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &Processor{takeoverSet: set, takeoverEnterpriseID: tc.priorPEN}
			c := &Processor{takeoverSet: set, takeoverEnterpriseID: tc.nextPEN}
			connectOwnershipTestStore(t, b)
			connectOwnershipTestStore(t, c)
			store := b.smContextStore.(*mongoSMContextStore)
			doc := smContextDocument{Ref: uuid.NewString(), Version: smContextSchemaVersion,
				OwnerID: b.sessionOwnerID, Generation: 2, Operation: uuid.NewString(), TakeoverSet: set,
				Payload: []byte("snapshot"), TakeoverPhase: tc.phase, TakeoverEnterpriseID: tc.priorPEN}
			_, err := store.collection.InsertOne(t.Context(), doc)
			require.NoError(t, err)
			t.Cleanup(func() { deleteMongoTestSMContext(t, b, doc.Ref) })
			work := &pendingSMContextTakeover{
				previous: doc,
				sm:       &smf_context.SMContext{Ref: doc.Ref, OwnershipGeneration: 3, OwnershipOperation: uuid.NewString()},
			}
			err = c.claimSMContextTakeover(store, work)
			if !tc.allowed {
				require.ErrorIs(t, err, ErrSMContextOwnershipLost)
				return
			}
			require.NoError(t, err)
			old := &smf_context.SMContext{Ref: doc.Ref, OwnershipGeneration: 2, OwnershipOperation: doc.Operation}
			require.ErrorIs(t, b.beginTakeoverSend(store, old, ""), ErrSMContextOwnershipLost)
			require.NoError(t, c.beginTakeoverSend(store, work.sm, "upf/10.0.0.1/0000000000000002"))
			require.NoError(t, c.claimSMContextTakeover(store, work))
			var persisted smContextDocument
			require.NoError(t, store.collection.FindOne(t.Context(), bson.M{"_id": doc.Ref}).Decode(&persisted))
			require.Equal(t, c.sessionOwnerID, persisted.OwnerID)
			require.Equal(t, int64(3), persisted.Generation)
			require.Equal(t, takeoverSending, persisted.TakeoverPhase)
			require.Equal(t, tc.nextPEN, persisted.TakeoverEnterpriseID)
			require.Contains(t, persisted.ReportFSEIDs, "upf/10.0.0.1/0000000000000002")
		})
	}
}

func TestMongoLeaseHolderSupersedesLiveOwners(t *testing.T) {
	set := "test.smfset.example.org"
	leader, other := &Processor{}, &Processor{}
	connectOwnershipTestStore(t, leader)
	connectOwnershipTestStore(t, other)
	leader.takeoverSet, other.takeoverSet = set, "other.smfset.example.org"
	store := leader.smContextStore.(*mongoSMContextStore)
	owners := store.takeoverOwners()
	previous, foreign := uuid.NewString(), uuid.NewString()
	for _, owner := range []bson.M{
		{"_id": previous, "set": set, "seen": time.Now()},
		{"_id": foreign, "set": other.takeoverSet, "seen": time.Now()},
		// A former leader marked this SMF while it was standby.
		{"_id": leader.sessionOwnerID, "set": set, "seen": time.Now(), "supersededBy": previous},
	} {
		_, err := owners.InsertOne(t.Context(), owner)
		require.NoError(t, err)
	}
	t.Cleanup(func() {
		_, err := owners.DeleteMany(context.Background(),
			bson.M{"_id": bson.M{"$in": []string{previous, foreign, leader.sessionOwnerID}}})
		require.NoError(t, err)
	})
	found := func(filter bson.M) bool {
		err := owners.FindOne(t.Context(), filter).Err()
		if errors.Is(err, mongo.ErrNoDocuments) {
			return false
		}
		require.NoError(t, err)
		return true
	}
	require.False(t, found(ownerUnavailable(previous, set)), "a live owner blocks takeover before the Lease term changes")
	require.True(t, found(ownerLive(previous, set)))

	require.NoError(t, leader.SupersedeSMContextOwners(t.Context()))
	require.True(t, found(ownerUnavailable(previous, set)), "the new Lease holder need not wait for heartbeat expiry")
	require.False(t, found(ownerLive(previous, set)))
	require.True(t, found(ownerLive(leader.sessionOwnerID, set)), "the new holder clears its own mark")
	require.True(t, found(ownerLive(foreign, other.takeoverSet)), "another SMF Set is unaffected")

	// A stale process that still refreshes its heartbeat stays superseded.
	_, err := owners.UpdateOne(t.Context(), bson.M{"_id": previous, "set": set},
		bson.M{"$currentDate": bson.M{"seen": true}}, options.UpdateOne().SetUpsert(true))
	require.NoError(t, err)
	require.True(t, found(ownerUnavailable(previous, set)))
}
