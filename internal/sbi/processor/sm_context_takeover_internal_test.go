package processor

import (
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/bson"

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
