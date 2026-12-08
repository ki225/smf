package processor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"

	nasie "github.com/free5gc/nas/ie"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/util/metrics/sbi"
)

const (
	smContextCollection    = "smfSessionContexts"
	smContextSchemaVersion = 1
	smContextStoreTimeout  = 3 * time.Second
)

var (
	ErrSMContextNotFound      = errors.New("persisted SM context not found")
	ErrSMContextStoreDisabled = errors.New("SM context persistence is disabled")
)

type smContextStore interface {
	save(context.Context, smf_context.SMContextSnapshot, smContextOwnership) error
	load(context.Context, string) (*smf_context.SMContextSnapshot, error)
	delete(context.Context, string, smContextOwnership) error
}

type mongoSMContextStore struct {
	collection *mongo.Collection
}

type smContextDocument struct {
	Ref     string `bson:"_id"`
	Version int    `bson:"version"`
	// JSON preserves the full unsigned PFCP SEID range without BSON int64 conversion.
	Payload              []byte   `bson:"payload"`
	OwnerID              string   `bson:"ownerId,omitempty"`
	Generation           int64    `bson:"generation,omitempty"`
	Operation            string   `bson:"operation,omitempty"`
	TakeoverSet          string   `bson:"takeoverSet,omitempty"`
	TakeoverPhase        string   `bson:"takeoverPhase,omitempty"`
	TakeoverEnterpriseID uint16   `bson:"takeoverEnterpriseId,omitempty"`
	ReportFSEIDs         []string `bson:"reportFSEIDs,omitempty"`
}

// ConnectSMContextStore is called before the SMF starts serving requests.
// TS 23.501 Annex C: secondary storage can retain NF context alongside the live copy.
// This implementation uses MongoDB for snapshots.
func (p *Processor) ConnectSMContextStore(ctx context.Context, uri, database string) (func() error, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(uri).SetTimeout(smContextStoreTimeout))
	if err != nil {
		return nil, errors.New("invalid SM context MongoDB connection settings")
	}
	closeClient := func() error {
		closeCtx, cancel := context.WithTimeout(context.Background(), smContextStoreTimeout)
		defer cancel()
		return client.Disconnect(closeCtx)
	}
	if err := client.Ping(ctx, readpref.Primary()); err != nil {
		_ = closeClient()
		return nil, fmt.Errorf("connect to SM context MongoDB primary: %w", err)
	}
	collection := client.Database(database).Collection(
		smContextCollection,
		options.Collection().
			SetReadPreference(readpref.Primary()).
			SetReadConcern(readconcern.Majority()).
			SetWriteConcern(writeconcern.Majority()),
	)
	p.smContextStore = &mongoSMContextStore{collection: collection}
	if p.sessionOwnerID == "" {
		p.sessionOwnerID = uuid.NewString()
	}
	return closeClient, nil
}

func (s *mongoSMContextStore) save(
	ctx context.Context, snapshot smf_context.SMContextSnapshot, ownership smContextOwnership,
) error {
	payload, err := json.Marshal(snapshot)
	if err != nil {
		return fmt.Errorf("encode SM context: %w", err)
	}
	filter := ownership.filter(snapshot.Ref)
	filter["payload"] = bson.M{"$exists": true}
	fields := bson.M{"version": smContextSchemaVersion, "payload": payload}
	if keys := snapshotReportKeys(snapshot); len(keys) > 0 {
		fields["reportFSEIDs"] = keys
	}
	write := bson.M{"$set": fields}
	if _, indexed := fields["reportFSEIDs"]; !indexed {
		write["$unset"] = bson.M{"reportFSEIDs": ""}
	}
	result, err := s.collection.UpdateOne(ctx, filter, write)
	return ownershipUpdateResult(result, err)
}

func (s *mongoSMContextStore) load(ctx context.Context, ref string) (*smf_context.SMContextSnapshot, error) {
	id := strings.TrimPrefix(ref, "urn:uuid:")
	var doc smContextDocument
	err := s.collection.FindOne(ctx, bson.M{"_id": id}).Decode(&doc)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, ErrSMContextNotFound
	}
	if err != nil {
		return nil, err
	}
	return doc.snapshot(id)
}

func (doc *smContextDocument) snapshot(id string) (*smf_context.SMContextSnapshot, error) {
	if len(doc.Payload) == 0 {
		return nil, ErrSMContextNotFound
	}
	if doc.Version != smContextSchemaVersion {
		return nil, fmt.Errorf("unsupported SM context version %d", doc.Version)
	}
	var snapshot smf_context.SMContextSnapshot
	if err := json.Unmarshal(doc.Payload, &snapshot); err != nil {
		return nil, fmt.Errorf("decode SM context: %w", err)
	}
	if strings.TrimPrefix(snapshot.Ref, "urn:uuid:") != id {
		return nil, errors.New("persisted SM context reference does not match its record")
	}
	return &snapshot, nil
}

func (s *mongoSMContextStore) delete(ctx context.Context, ref string, ownership smContextOwnership) error {
	// Retain the owner fence until asynchronous release cleanup finishes.
	result, err := s.collection.UpdateOne(ctx, ownership.filter(ref),
		bson.M{"$unset": bson.M{"payload": "", "reportFSEIDs": ""}})
	return ownershipUpdateResult(result, err)
}

// LoadSMContextSnapshot reads shared state without acquiring session ownership.
func (p *Processor) LoadSMContextSnapshot(ctx context.Context, ref string) (*smf_context.SMContextSnapshot, error) {
	if p.smContextStore == nil {
		return nil, ErrSMContextStoreDisabled
	}
	return p.smContextStore.load(ctx, ref)
}

func (p *Processor) saveSMContext(sm *smf_context.SMContext) error {
	return p.saveSMContextWithContext(context.Background(), sm)
}

func (p *Processor) snapshotSMContext(sm *smf_context.SMContext) smf_context.SMContextSnapshot {
	if p.takeoverSet != "" {
		return sm.SnapshotForRecovery()
	}
	return sm.Snapshot()
}

func (p *Processor) saveSMContextWithContext(ctx context.Context, sm *smf_context.SMContext) error {
	if !p.canMutateSession() {
		return ErrSMContextOwnershipLost
	}
	if p.smContextStore == nil {
		return nil
	}
	if sm.PFCPReleaseDone || smf_context.GetSMContextByRef(sm.Ref) != sm {
		return nil
	}
	sm.PersistenceAttempted = true
	if err := p.smContextStore.save(ctx, p.snapshotSMContext(sm), p.sessionOwnership(sm)); err != nil {
		return err
	}
	p.snapshotRetries.Delete(sm)
	return nil
}

// retrySMContextSnapshot runs under SMLock and saves the current state.
func (p *Processor) retrySMContextSnapshot(ctx context.Context, sm *smf_context.SMContext, now time.Time) {
	due, pending := p.snapshotRetries.Load(sm)
	if !pending {
		return
	}
	switch sm.State() {
	case smf_context.InActive, smf_context.InActivePending:
		p.snapshotRetries.Delete(sm)
		return
	}
	if sm.PFCPReleaseDone || smf_context.GetSMContextByRef(sm.Ref) != sm {
		p.snapshotRetries.Delete(sm)
		return
	}
	if now.Before(due.(time.Time)) || ctx.Err() != nil {
		return
	}
	if err := p.saveSMContextWithContext(ctx, sm); err != nil {
		sm.Log.Warnf("Retry persisting SM context: %v", err)
		p.snapshotRetries.Store(sm, time.Now().Add(smContextStoreTimeout))
	}
}

func (p *Processor) persistNewSMContext(c *gin.Context, sm *smf_context.SMContext) bool {
	if err := p.createSMContextSnapshot(sm); err != nil {
		sm.Log.Errorf("Save new SM context: %v", err)
		// TS 29.502 5.2.2.2.1: include a NAS Establishment Reject when the
		// Create request carried N1 SM information and the SMF can build a reply.
		p.makeEstRejectResAndReleaseSMContext(c, sm, nasie.Cause5GSM_NwFailure, smContextStoreProblem(c))
		return false
	}
	return true
}

func (p *Processor) deleteSMContextSnapshot(sm *smf_context.SMContext) error {
	if !p.canMutateSession() {
		return ErrSMContextOwnershipLost
	}
	p.snapshotRetries.Delete(sm)
	if p.smContextStore == nil || (!sm.PersistenceAttempted && sm.OwnershipGeneration == 0) {
		return nil
	}
	for _, session := range sm.PFCPContext {
		if session != nil && session.RemoteSEID != 0 {
			// The UPF may still hold this session after a failed N4 deletion.
			// Keep the last snapshot while the remaining session is known.
			return nil
		}
	}
	if err := p.smContextStore.delete(context.Background(), sm.Ref, p.sessionOwnership(sm)); err != nil {
		return err
	}
	sm.PersistenceAttempted = false
	return nil
}

func (p *Processor) renderStoredSMContextUpdate(
	c *gin.Context, sm *smf_context.SMContext, response models.UpdateSmContextResponse200,
) {
	var err error
	if sm.PFCPReleaseDone {
		err = p.deleteSMContextSnapshot(sm)
	} else {
		err = p.saveSMContext(sm)
	}
	if err != nil {
		sm.Log.Errorf("Persist updated SM context: %v", err)
		if response.JsonData.N2SmInfoType == models.Smf_PDUSess_N2SmInfoType_PDU_RES_MOD_CFM {
			// TS 29.502 5.2.2.3.7 step 2a: return Modify Confirm on success.
			// Retry storage separately because N4 already applied the change.
			p.snapshotRetries.Store(sm, time.Now().Add(smContextStoreTimeout))
			c.Render(http.StatusOK, openapi.MultipartRelatedRender{Data: response})
			return
		}
		body := models.Smf_PDUSess_SmContextUpdateError{Error: smContextStoreProblem(c)}
		if response.JsonData.UpCnxState == models.Smf_PDUSess_UpCnxState_ACTIVATING {
			// TS 29.502 5.2.2.3.2.2: report DEACTIVATED when UP activation fails.
			// AMF will not receive the N2 setup request carried by the success response.
			sm.UpCnxState = models.Smf_PDUSess_UpCnxState_DEACTIVATED
			body.UpCnxState = sm.UpCnxState
		}
		c.JSON(http.StatusInternalServerError, body)
		return
	}
	c.Render(http.StatusOK, openapi.MultipartRelatedRender{Data: response})
}

// TS 29.500 Table 5.2.7.2-1: SYSTEM_FAILURE maps to HTTP 500.
func smContextStoreProblem(c *gin.Context) *models.Smf_PDUSess_ExtProblemDetails {
	problem := &models.Smf_PDUSess_ExtProblemDetails{
		Status: http.StatusInternalServerError, Cause: "SYSTEM_FAILURE",
	}
	c.Set(sbi.IN_PB_DETAILS_CTX_STR, problem.Cause)
	return problem
}
