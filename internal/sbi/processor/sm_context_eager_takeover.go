package processor

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/free5gc/smf/internal/logger"
)

const eagerTakeoverInitialBackoff = 250 * time.Millisecond

// RunEagerTakeover restores, right after SMF Set promotion, every SM context
// of the Set that another owner still holds. It only enumerates candidates
// and delegates each one to lookupOrTakeoverSMContext, so the lazy path's
// per-session locks, ownership CAS and PFCP fencing apply unchanged. Sessions
// that cannot be restored here remain recoverable by the lazy path.
// It blocks until all candidates were processed, the retry window closed, or
// the loop was stopped by a lost leadership or a cancelled ctx.
func (p *Processor) RunEagerTakeover(ctx context.Context, concurrency int) {
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok || p.takeoverSet == "" {
		return
	}
	if concurrency < 1 {
		concurrency = 1
	}
	started := time.Now()
	logger.PduSessLog.Infof("Eager SM context takeover started (concurrency %d)", concurrency)

	loopCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var restored, notFound, failed, abandoned atomic.Int64
	var stopped atomic.Bool
	stop := func() {
		stopped.Store(true)
		cancel()
	}

	refs := make(chan string)
	var workers sync.WaitGroup
	for range concurrency {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for id := range refs {
				if loopCtx.Err() != nil || !p.canMutateSession() {
					continue // drain without further claims
				}
				err := p.eagerTakeoverOne(loopCtx, id, started)
				switch {
				case err == nil:
					restored.Add(1)
				case errors.Is(err, ErrSMContextOwnershipLost) || loopCtx.Err() != nil || !p.canMutateSession():
					stop()
				case errors.Is(err, errTakeoverUnavailable):
					abandoned.Add(1)
				case errors.Is(err, ErrSMContextNotFound):
					notFound.Add(1)
				default:
					failed.Add(1)
					logger.PduSessLog.Warnf("Eager takeover of SM context %s: %v", id, err)
				}
			}
		}()
	}

	err := p.streamTakeoverCandidates(loopCtx, store, refs)
	close(refs)
	workers.Wait()
	if err != nil && loopCtx.Err() == nil {
		logger.PduSessLog.Warnf("Eager SM context takeover: list candidates: %v", err)
	}
	logger.PduSessLog.Infof(
		"Eager SM context takeover finished in %s: restored=%d notFound=%d failed=%d unavailable=%d stopped=%t",
		time.Since(started).Round(time.Millisecond), restored.Load(), notFound.Load(), failed.Load(),
		abandoned.Load(), stopped.Load() || ctx.Err() != nil)
}

func (p *Processor) streamTakeoverCandidates(ctx context.Context, store *mongoSMContextStore, refs chan<- string) error {
	filter := bson.M{"takeoverSet": p.takeoverSet, "payload": bson.M{"$exists": true},
		"ownerId": bson.M{"$ne": p.sessionOwnerID}}
	cursor, err := store.collection.Find(ctx, filter, options.Find().SetProjection(bson.M{"_id": 1}))
	if err != nil {
		return err
	}
	defer func() { _ = cursor.Close(context.Background()) }()
	for cursor.Next(ctx) {
		var doc struct {
			ID string `bson:"_id"`
		}
		if err := cursor.Decode(&doc); err != nil {
			return err
		}
		select {
		case refs <- doc.ID:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return cursor.Err()
}

// eagerTakeoverOne retries a session whose owner is not yet known to be gone
// until takeoverOwnerExpiry has passed since the loop started.
func (p *Processor) eagerTakeoverOne(ctx context.Context, id string, started time.Time) error {
	id2, err := uuid.Parse(id)
	if err != nil {
		return ErrSMContextNotFound
	}
	ref := id2.URN() // the in-memory registry is keyed by URN
	backoff := eagerTakeoverInitialBackoff
	for {
		_, err := p.lookupOrTakeoverSMContext(ref)
		if !errors.Is(err, errTakeoverUnavailable) {
			return err
		}
		remaining := takeoverOwnerExpiry - time.Since(started)
		if remaining <= 0 {
			return err
		}
		timer := time.NewTimer(min(backoff, remaining))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
	}
}
