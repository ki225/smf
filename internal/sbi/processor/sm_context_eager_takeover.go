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

const (
	eagerTakeoverInitialBackoff = 250 * time.Millisecond
	// Long enough for a live previous owner's heartbeat to expire.
	eagerTakeoverRetryWindow = takeoverOwnerExpiry + 2*takeoverOwnerHeartbeat
)

// RunEagerTakeover restores, right after SMF Set promotion, every SM context
// of the Set that another owner still holds. It only enumerates candidates
// and delegates each one to lookupOrTakeoverSMContext, so the lazy path's
// per-session locks, ownership CAS and PFCP fencing apply unchanged. Sessions
// that cannot be restored here remain recoverable by the lazy path.
//
// The first pass never waits in place. A session whose previous owner is
// still live is deferred to later passes with backoff, until the owner
// heartbeat must have expired. Any other unavailable session is permanent for
// this loop. Only a lost SMF Set leadership or a cancelled ctx stops the loop;
// a CAS conflict on one session is re-read once and then skipped.
func (p *Processor) RunEagerTakeover(ctx context.Context, concurrency int) {
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok || p.takeoverSet == "" {
		return
	}
	concurrency = max(concurrency, 1)
	started := time.Now()
	deadline := started.Add(eagerTakeoverRetryWindow)
	logger.PduSessLog.Infof("Eager SM context takeover started (concurrency %d)", concurrency)

	loopCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var c eagerTakeoverCounts
	stop := func() {
		c.stopped.Store(true)
		cancel()
	}

	refs := make(chan string)
	var listErr error
	go func() {
		defer close(refs)
		listErr = p.streamTakeoverCandidates(loopCtx, store, refs)
	}()
	deferred := p.eagerTakeoverPass(loopCtx, refs, concurrency, &c, stop)
	if listErr != nil && loopCtx.Err() == nil {
		logger.PduSessLog.Warnf("Eager SM context takeover: list candidates: %v", listErr)
	}
	for backoff := eagerTakeoverInitialBackoff; len(deferred) != 0 && loopCtx.Err() == nil; backoff *= 2 {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			break
		}
		timer := time.NewTimer(min(backoff, remaining))
		select {
		case <-loopCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
		if loopCtx.Err() != nil {
			break
		}
		retry := make(chan string)
		go func(ids []string) {
			defer close(retry)
			for _, id := range ids {
				select {
				case retry <- id:
				case <-loopCtx.Done():
					return
				}
			}
		}(deferred)
		deferred = p.eagerTakeoverPass(loopCtx, retry, concurrency, &c, stop)
	}
	c.unavailable.Add(int64(len(deferred)))
	logger.PduSessLog.Infof(
		"Eager SM context takeover finished in %s: restored=%d notFound=%d conflicts=%d failed=%d unavailable=%d stopped=%t",
		time.Since(started).Round(time.Millisecond), c.restored.Load(), c.notFound.Load(), c.conflicts.Load(),
		c.failed.Load(), c.unavailable.Load(), c.stopped.Load() || ctx.Err() != nil)
}

type eagerTakeoverCounts struct {
	restored, notFound, conflicts, failed, unavailable atomic.Int64
	stopped                                            atomic.Bool
}

// eagerTakeoverPass processes ids with a bounded worker pool and returns the
// ids whose previous owner was still live.
func (p *Processor) eagerTakeoverPass(
	ctx context.Context, ids <-chan string, concurrency int, c *eagerTakeoverCounts, stop func(),
) []string {
	var (
		workers  sync.WaitGroup
		mu       sync.Mutex
		deferred []string
	)
	for range concurrency {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for id := range ids {
				if ctx.Err() != nil || !p.canMutateSession() {
					stop()
					continue // drain without further claims
				}
				err := p.eagerTakeoverOne(id)
				switch {
				case err == nil:
					c.restored.Add(1)
				case ctx.Err() != nil || !p.canMutateSession():
					stop()
				case errors.Is(err, errTakeoverOwnerLive):
					mu.Lock()
					deferred = append(deferred, id)
					mu.Unlock()
				case errors.Is(err, errTakeoverUnavailable):
					c.unavailable.Add(1)
				case errors.Is(err, ErrSMContextNotFound):
					c.notFound.Add(1)
				case errors.Is(err, ErrSMContextOwnershipLost):
					// Still the leader: the session changed after our read.
					c.conflicts.Add(1)
					logger.PduSessLog.Infof("Eager takeover of SM context %s skipped after a concurrent change", id)
				default:
					c.failed.Add(1)
					logger.PduSessLog.Warnf("Eager takeover of SM context %s: %v", id, err)
				}
			}
		}()
	}
	workers.Wait()
	return deferred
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

// eagerTakeoverOne takes over one session. A CAS conflict while this SMF is
// still the leader means the previous owner changed the session after it was
// read, so the session is re-read once.
func (p *Processor) eagerTakeoverOne(id string) error {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return ErrSMContextNotFound
	}
	ref := parsed.URN() // the in-memory registry is keyed by URN
	_, err = p.lookupOrTakeoverSMContext(ref)
	if errors.Is(err, ErrSMContextOwnershipLost) && p.canMutateSession() {
		_, err = p.lookupOrTakeoverSMContext(ref)
	}
	return err
}
