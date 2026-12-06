package processor

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"
	"go.mongodb.org/mongo-driver/v2/mongo/readpref"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"

	"github.com/free5gc/openapi/models"
	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/smf/internal/logger"
	"github.com/free5gc/util/metrics/sbi"
)

const (
	takeoverOwnerHeartbeat = 2 * time.Second
	takeoverOwnerExpiry    = 8 * time.Second
)

var errTakeoverUnavailable = errors.New("SM context takeover is unavailable")

type pendingSMContextTakeover struct {
	sm        *smf_context.SMContext
	snapshot  *smf_context.SMContextSnapshot
	previous  smContextDocument
	rollback  func()
	accepted  bool
	uncertain bool
	rejection uint8
}

type takeoverReportPeer struct {
	IP         net.IP
	RemoteSEID uint64
}

func (s *mongoSMContextStore) takeoverOwners() *mongo.Collection {
	return s.collection.Database().Collection("smfSessionOwners", options.Collection().
		SetReadPreference(readpref.Primary()).
		SetReadConcern(readconcern.Majority()).
		SetWriteConcern(writeconcern.Majority()))
}

// EnableSMContextTakeover is called before starting PFCP and SBI. Each SMF uses
// a process-specific owner identity, including after a restart of the same NF.
func (p *Processor) EnableSMContextTakeover(ctx context.Context, setID string) error {
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok {
		return ErrSMContextStoreDisabled
	}
	owners := store.takeoverOwners()
	heartbeat := func() error {
		filter := bson.M{"_id": p.sessionOwnerID, "set": setID}
		_, err := owners.UpdateOne(ctx, filter, bson.M{"$currentDate": bson.M{"seen": true}},
			options.UpdateOne().SetUpsert(true))
		return err
	}
	setID = strings.ToLower(setID)
	if err := heartbeat(); err != nil {
		return fmt.Errorf("register SM context owner: %w", err)
	}
	p.takeoverSet = setID
	go func() {
		ticker := time.NewTicker(takeoverOwnerHeartbeat)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := heartbeat(); err != nil && ctx.Err() == nil {
					logger.PduSessLog.Warnf("Refresh SM context owner heartbeat: %v", err)
				}
			}
		}
	}()
	return nil
}

func (p *Processor) lookupOrTakeoverSMContext(ref string) (*smf_context.SMContext, error) {
	store, enabled := p.smContextStore.(*mongoSMContextStore)
	if local := smf_context.GetSMContextByRef(ref); local != nil || !enabled || p.takeoverSet == "" {
		return local, nil
	}
	id, err := uuid.Parse(ref)
	if err != nil {
		return nil, ErrSMContextNotFound
	}
	ref = id.URN()
	hash := fnv.New32a()
	_, _ = hash.Write(id[:])
	lock := &p.takeoverLocks[hash.Sum32()%uint32(len(p.takeoverLocks))]
	lock.Lock()
	defer lock.Unlock()
	if local := smf_context.GetSMContextByRef(ref); local != nil {
		return local, nil
	}

	value, pending := p.pendingTakeovers.Load(ref)
	var work *pendingSMContextTakeover
	if pending {
		work = value.(*pendingSMContextTakeover)
	} else {
		work, err = p.prepareSMContextTakeover(store, id.String())
		if err != nil {
			return nil, err
		}
		p.pendingTakeovers.Store(ref, work)
	}
	if work.rejection != 0 {
		return nil, p.finishRejectedTakeover(store, work)
	}
	if err := p.claimSMContextTakeover(store, work); err != nil {
		if errors.Is(err, ErrSMContextOwnershipLost) {
			p.removePendingTakeover(work, true)
		}
		return nil, err
	}
	for _, session := range work.sm.PFCPContext {
		p.pendingTakeoverReports.Store(session.LocalSEID, takeoverReportPeer{
			IP: session.NodeID.ResolveNodeIdToIp(), RemoteSEID: session.RemoteSEID,
		})
	}
	if !work.accepted {
		cause, sent, err := p.transferPFCPControl(work.sm, work.snapshot)
		if err != nil {
			work.uncertain = work.uncertain || sent
			return nil, err
		}
		if cause != ie.CauseRequestAccepted {
			if work.uncertain && cause != ie.CauseSessionContextNotFound {
				// This rejection only applies to the latest attempt. A previous
				// request with no response may already have moved N4 control.
				return nil, fmt.Errorf("UPF rejected PFCP session takeover retry with cause %d", cause)
			}
			work.rejection = cause
			return nil, p.finishRejectedTakeover(store, work)
		}
		work.accepted = true
	}
	// A confirmed N4 transfer needs only the persistence step on retry.
	recovered := work.sm.SnapshotForRecovery()
	if recovered.Recovery == nil || !recovered.Recovery.RecoveryTime.Equal(work.snapshot.Recovery.RecoveryTime) {
		return nil, errors.New("restored SM context is no longer recoverable")
	}
	recovered.Recovery.InheritRecoverySubscription(work.snapshot.Recovery)
	if err := store.save(context.Background(), recovered, p.sessionOwnership(work.sm)); err != nil {
		return nil, err
	}
	work.sm.SMLock.Lock()
	defer work.sm.SMLock.Unlock()
	if err := smf_context.PublishRecoveredSMContext(work.sm, work.snapshot); err != nil {
		return nil, err
	}
	p.endSessionOperation(work.sm)
	p.removePendingTakeover(work, false)
	return work.sm, nil
}

func (p *Processor) removePendingTakeover(work *pendingSMContextTakeover, discard bool) {
	for _, session := range work.sm.PFCPContext {
		p.pendingTakeoverReports.Delete(session.LocalSEID)
	}
	if discard {
		work.rollback()
	}
	p.pendingTakeovers.Delete(work.sm.Ref)
}

func (p *Processor) finishRejectedTakeover(store *mongoSMContextStore, work *pendingSMContextTakeover) error {
	filter := p.sessionOwnership(work.sm).filter(work.sm.Ref)
	if work.rejection == ie.CauseSessionContextNotFound {
		if _, err := store.collection.DeleteOne(context.Background(), filter); err != nil {
			return err
		}
		p.removePendingTakeover(work, true)
		return ErrSMContextNotFound
	}
	// Retain the snapshot and its increased generation. With no current
	// owner, any eligible SMF can make the next attempt immediately.
	if _, err := store.collection.UpdateOne(context.Background(), filter,
		bson.M{"$unset": bson.M{"operation": "", "ownerId": ""}}); err != nil {
		return err
	}
	p.removePendingTakeover(work, true)
	return fmt.Errorf("UPF rejected PFCP session takeover with cause %d", work.rejection)
}

func (p *Processor) prepareSMContextTakeover(store *mongoSMContextStore, id string) (*pendingSMContextTakeover, error) {
	var doc smContextDocument
	filter := bson.M{"_id": id, "takeoverSet": p.takeoverSet, "payload": bson.M{"$exists": true}}
	if err := store.collection.FindOne(context.Background(), filter).Decode(&doc); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrSMContextNotFound
		}
		return nil, err
	}
	if doc.OwnerID == p.sessionOwnerID || doc.Operation != "" ||
		doc.Generation < 1 || doc.Generation == math.MaxInt64 {
		return nil, errTakeoverUnavailable
	}
	// MongoDB timestamps the owner heartbeat and evaluates expiry on the same clock.
	if doc.OwnerID != "" {
		expired := bson.M{"_id": doc.OwnerID, "set": p.takeoverSet,
			"$expr": bson.M{"$lt": bson.A{"$seen", bson.M{"$subtract": bson.A{"$$NOW", takeoverOwnerExpiry.Milliseconds()}}}}}
		if err := store.takeoverOwners().FindOne(context.Background(), expired).Err(); err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return nil, errTakeoverUnavailable
			}
			return nil, err
		}
	}
	snapshot, err := doc.snapshot(id)
	if err != nil {
		return nil, err
	}
	if snapshot.Recovery == nil {
		return nil, errTakeoverUnavailable
	}
	upi := smf_context.GetUserPlaneInformation()
	upi.Mu.RLock()
	defer upi.Mu.RUnlock()
	sm, rollback, err := smf_context.PrepareSMContextRecovery(snapshot, upi)
	if err != nil {
		return nil, err
	}
	sm.OwnershipGeneration, sm.OwnershipOperation, sm.PersistenceAttempted = doc.Generation+1, uuid.NewString(), true
	return &pendingSMContextTakeover{sm: sm, snapshot: snapshot, previous: doc, rollback: rollback}, nil
}

func (p *Processor) claimSMContextTakeover(store *mongoSMContextStore, work *pendingSMContextTakeover) error {
	prev, claim := work.previous, p.sessionOwnership(work.sm)
	// Match the payload as well as the generation. The prior owner can finish
	// an update in the same generation between our read and this CAS.
	previous := bson.M{"ownerId": prev.OwnerID, "generation": prev.Generation,
		"operation": bson.M{"$exists": false}, "payload": prev.Payload}
	if prev.OwnerID == "" {
		previous["ownerId"] = bson.M{"$exists": false}
	}
	filter := bson.M{"_id": prev.Ref, "takeoverSet": p.takeoverSet, "$or": bson.A{
		previous,
		bson.M{"ownerId": claim.ownerID, "generation": claim.generation, "operation": claim.operation},
	}}
	result, err := store.collection.UpdateOne(context.Background(), filter, bson.M{"$set": bson.M{
		"ownerId": claim.ownerID, "generation": claim.generation, "operation": claim.operation,
	}})
	return ownershipUpdateResult(result, err)
}

func (p *Processor) transferPFCPControl(sm *smf_context.SMContext, snapshot *smf_context.SMContextSnapshot) (
	cause uint8, attempted bool, err error,
) {
	client, ok := p.getActivePFCPClient().(SessionModificationPFCPClient)
	if !ok {
		return 0, false, errors.New("PFCP Session Modification client is unavailable")
	}
	upf := sm.SelectedUPF.UPF
	ctx, finish, err := upf.BeginSessionWork()
	if err != nil {
		return 0, false, err
	}
	defer finish()
	if !upf.RecoveryTimeStamp().Equal(snapshot.Recovery.RecoveryTime) {
		return 0, false, errors.New("UPF restarted since the snapshot was taken")
	}
	nodeIP := upf.NodeID.ResolveNodeIdToIp()
	session := sm.PFCPContext[nodeIP.String()]
	if session == nil {
		return 0, false, errors.New("no PFCP session for the persisted UPF")
	}
	local := smf_context.GetSelf()
	addr := local.ExternalIP()
	nodeID := ie.NewNodeIDHeuristic(p.Config().Configuration.PFCP.NodeID)
	if addr == nil || addr.IsUnspecified() || nodeID == nil {
		return 0, false, errors.New("local PFCP Node ID or CP F-SEID address is unavailable")
	}
	var ipv6 net.IP
	if addr.To4() == nil {
		ipv6 = addr
	}
	req := message.NewSessionModificationRequest(0, 0, session.RemoteSEID, 0, 0,
		nodeID, ie.NewFSEID(session.LocalSEID, addr.To4(), ipv6))
	reply, err := client.SendSessionModificationRequest(ctx, req, &net.UDPAddr{IP: nodeIP, Port: pfcpPeerPort}, session.LocalSEID)
	if err != nil {
		return 0, true, fmt.Errorf("transfer PFCP session control: %w", err)
	}
	if reply == nil || reply.Cause == nil {
		return 0, true, errors.New("invalid response to PFCP session takeover")
	}
	cause, err = reply.Cause.Cause()
	if err != nil {
		return 0, true, err
	}
	if cause == ie.CauseRequestAccepted && reply.SEID() == session.LocalSEID {
		return cause, true, nil
	}
	if cause >= ie.CauseRequestRejected && (reply.SEID() == session.LocalSEID || reply.SEID() == 0) {
		return cause, true, nil
	}
	return 0, true, fmt.Errorf("unexpected PFCP session takeover result with cause %d and SEID %d", cause, reply.SEID())
}

func takeoverLookupProblem(c *gin.Context, ref string, err error) *models.Smf_PDUSess_ExtProblemDetails {
	switch {
	case errors.Is(err, ErrSMContextNotFound), errors.Is(err, ErrSMContextOwnershipLost),
		errors.Is(err, errTakeoverUnavailable), err == nil:
		c.Set(sbi.IN_PB_DETAILS_CTX_STR, CONTEXT_NOT_FOUND)
		return &models.Smf_PDUSess_ExtProblemDetails{Status: http.StatusNotFound, Cause: CONTEXT_NOT_FOUND}
	default:
		logger.PduSessLog.Warnf("Recover SM context %s: %v", ref, err)
		return smContextStoreProblem(c)
	}
}
