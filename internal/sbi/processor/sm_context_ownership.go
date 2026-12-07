package processor

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/free5gc/openapi/models"
	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/util/metrics/sbi"
)

var ErrSMContextOwnershipLost = errors.New("SM context owner, generation, or operation no longer matches")

// TS 23.501 Annex C: concurrent access to stored NF context is implementation-specific.
// A generation and operation reservation are used here to serialize mutations.
type smContextOwnership struct {
	ownerID    string
	generation int64
	operation  string
}

func (ownership smContextOwnership) filter(ref string) bson.M {
	return bson.M{
		"_id": strings.TrimPrefix(ref, "urn:uuid:"), "ownerId": ownership.ownerID,
		"generation": ownership.generation, "operation": ownership.operation,
	}
}

func ownershipUpdateResult(result *mongo.UpdateResult, err error) error {
	if err == nil && result.MatchedCount == 0 {
		return ErrSMContextOwnershipLost
	}
	return err
}

func (p *Processor) sessionOwnership(sm *smf_context.SMContext) smContextOwnership {
	return smContextOwnership{p.sessionOwnerID, sm.OwnershipGeneration, sm.OwnershipOperation}
}

type SMContextOwner struct {
	ID         string
	Generation int64
	Busy       bool
}

// ReadSMContextOwner returns the generation for an explicit acquisition attempt.
func (p *Processor) ReadSMContextOwner(ctx context.Context, ref string) (SMContextOwner, error) {
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok {
		return SMContextOwner{}, ErrSMContextStoreDisabled
	}
	filter := bson.M{"_id": strings.TrimPrefix(ref, "urn:uuid:"), "payload": bson.M{"$exists": true}}
	projection := options.FindOne().SetProjection(bson.M{"ownerId": 1, "generation": 1, "operation": 1})
	var doc smContextDocument
	err := store.collection.FindOne(ctx, filter, projection).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		err = ErrSMContextNotFound
	}
	return SMContextOwner{ID: doc.OwnerID, Generation: doc.Generation, Busy: doc.Operation != ""}, err
}

// AcquireSMContextOwnership transfers control using the previously observed generation.
// The caller authorizes the transfer. A busy session cannot transfer during an operation.
// Generation zero is reserved for snapshots written before ownership was added.
func (p *Processor) AcquireSMContextOwnership(ctx context.Context, ref string, generation int64) (int64, error) {
	if !p.canMutateSession() {
		return 0, ErrSMContextOwnershipLost
	}
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok {
		return 0, ErrSMContextStoreDisabled
	}
	if ref == "" || generation < 0 || generation == math.MaxInt64 {
		return 0, errors.New("invalid SM context reference or generation")
	}
	filter := bson.M{
		"_id": strings.TrimPrefix(ref, "urn:uuid:"), "generation": generation,
		"operation": bson.M{"$exists": false},
		"payload":   bson.M{"$exists": true},
	}
	if generation == 0 {
		filter["generation"] = bson.M{"$exists": false}
		filter["ownerId"] = bson.M{"$exists": false}
	}
	next := generation + 1
	result, err := store.collection.UpdateOne(ctx, filter,
		bson.M{"$set": bson.M{"ownerId": p.sessionOwnerID, "generation": next}})
	if err := ownershipUpdateResult(result, err); err != nil {
		return 0, err
	}
	return next, nil
}

func (p *Processor) removeSessionOwnershipTombstone(sm *smf_context.SMContext) error {
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok || sm.OwnershipGeneration == 0 {
		return nil
	}
	filter := p.sessionOwnership(sm).filter(sm.Ref)
	filter["payload"] = bson.M{"$exists": false}
	_, err := store.collection.DeleteOne(context.Background(), filter)
	return err
}

func (p *Processor) createSMContextSnapshot(sm *smf_context.SMContext) error {
	if !p.canMutateSession() {
		return ErrSMContextOwnershipLost
	}
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok {
		return p.saveSMContext(sm)
	}
	payload, err := json.Marshal(sm.Snapshot())
	if err != nil {
		return err
	}
	sm.OwnershipGeneration = 1
	sm.OwnershipOperation = uuid.NewString()
	sm.PersistenceAttempted = true
	_, err = store.collection.InsertOne(context.Background(), smContextDocument{
		Ref: strings.TrimPrefix(sm.Ref, "urn:uuid:"), Version: smContextSchemaVersion,
		Payload: payload, OwnerID: p.sessionOwnerID, Generation: sm.OwnershipGeneration, Operation: sm.OwnershipOperation,
		TakeoverSet: p.takeoverSet,
	})
	return err
}

// beginSessionOperation reserves a generation before a procedure mutates SBI
// or PFCP state. The caller holds SMLock until after endSessionOperation.
func (p *Processor) beginSessionOperation(sm *smf_context.SMContext) error {
	if !p.canMutateSession() {
		return ErrSMContextOwnershipLost
	}
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok {
		return nil
	}
	if sm.OwnershipGeneration == 0 || smf_context.GetSMContextByRef(sm.Ref) != sm {
		return ErrSMContextOwnershipLost
	}
	// A failed finish may have left a MongoDB reservation. Retry only this
	// process's exact operation before attempting to reserve another one.
	if err := p.finishSessionOperation(sm); err != nil {
		return err
	}
	sm.OwnershipOperation = uuid.NewString()
	filter := p.sessionOwnership(sm).filter(sm.Ref)
	filter["operation"] = bson.M{"$exists": false}
	result, err := store.collection.UpdateOne(context.Background(), filter,
		bson.M{"$set": bson.M{"operation": sm.OwnershipOperation}})
	return ownershipUpdateResult(result, err)
}

func (p *Processor) beginSessionCleanup(sm *smf_context.SMContext) error {
	// Failed creates that never touched the store can clean up their local resources.
	if sm.OwnershipGeneration == 0 && !sm.PersistenceAttempted {
		for _, session := range sm.PFCPContext {
			if session != nil && session.RemoteSEID != 0 {
				return p.beginSessionOperation(sm)
			}
		}
		return nil
	}
	return p.beginSessionOperation(sm)
}

func (p *Processor) finishSessionOperation(sm *smf_context.SMContext) error {
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok || sm.OwnershipOperation == "" {
		return nil
	}
	_, err := store.collection.UpdateOne(context.Background(), p.sessionOwnership(sm).filter(sm.Ref),
		bson.M{"$unset": bson.M{"operation": "", "takeoverPhase": "", "takeoverEnterpriseId": ""}})
	if err == nil {
		sm.OwnershipOperation = ""
	}
	return err
}

func (p *Processor) endSessionOperation(sm *smf_context.SMContext) {
	if err := p.finishSessionOperation(sm); err != nil {
		sm.Log.Warnf("Release SM context operation: %v", err)
	}
}

func (p *Processor) allowSessionOperation(sm *smf_context.SMContext) bool {
	if err := p.beginSessionOperation(sm); err != nil {
		sm.Log.Warnf("SM context operation rejected: %v", err)
		return false
	}
	return true
}

func (p *Processor) reserveSBISessionOperation(c *gin.Context, sm *smf_context.SMContext) *models.Smf_PDUSess_ExtProblemDetails {
	err := p.beginSessionOperation(sm)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrSMContextOwnershipLost):
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, CONTEXT_NOT_FOUND)
		return &models.Smf_PDUSess_ExtProblemDetails{
			Status: http.StatusNotFound, Cause: CONTEXT_NOT_FOUND, Detail: "SM context is not owned by this SMF generation",
		}
	default:
		sm.Log.Warnf("Reserve SM context operation: %v", err)
		return smContextStoreProblem(c)
	}
}

func (p *Processor) allowSBISessionOperation(c *gin.Context, sm *smf_context.SMContext) bool {
	problem := p.reserveSBISessionOperation(c, sm)
	if problem == nil {
		return true
	}
	c.Header("Content-Type", "application/problem+json")
	c.JSON(int(problem.Status), models.ProblemDetails{Status: problem.Status, Cause: problem.Cause, Detail: problem.Detail})
	return false
}
