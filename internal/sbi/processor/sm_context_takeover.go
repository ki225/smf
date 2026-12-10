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
	takeoverPrepared       = "prepared"
	takeoverSending        = "sending"
)

var errTakeoverUnavailable = errors.New("SM context takeover is unavailable")

// errTakeoverOwnerLive is the only unavailable case that can clear with time:
// the previous owner is neither expired nor superseded yet.
var errTakeoverOwnerLive = fmt.Errorf("%w: previous owner is live", errTakeoverUnavailable)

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
func (p *Processor) EnableSMContextTakeover(ctx context.Context, setID string, enterprise uint16) error {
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
	if _, err := store.collection.Indexes().CreateOne(ctx, mongo.IndexModel{
		Keys: bson.D{{Key: "takeoverSet", Value: 1}, {Key: "reportFSEIDs", Value: 1}},
	}); err != nil {
		return fmt.Errorf("index PFCP Report identity: %w", err)
	}
	if err := heartbeat(); err != nil {
		return fmt.Errorf("register SM context owner: %w", err)
	}
	p.takeoverSet = setID
	p.takeoverEnterpriseID = enterprise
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

// SupersedeSMContextOwners runs after this SMF wins the SMF Set Lease and has
// been assigned the shared N4 VIP, which the HA controller grants only after
// confirming that the previous holder stopped or was fenced. Every other owner
// identity of the Set predates this Lease term. Marking those owners
// superseded lets this SMF take over their sessions without waiting for the
// owner heartbeat to expire. The mark is permanent because each SMF process
// uses a new owner identity. The ownership CAS still rejects any session with
// an in-flight operation.
func (p *Processor) SupersedeSMContextOwners(ctx context.Context) error {
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok || p.takeoverSet == "" {
		return nil
	}
	if !p.canMutateSession() {
		return ErrSMContextOwnershipLost
	}
	owners := store.takeoverOwners()
	if _, err := owners.UpdateOne(ctx, bson.M{"_id": p.sessionOwnerID, "set": p.takeoverSet},
		bson.M{"$unset": bson.M{"supersededBy": ""}}); err != nil {
		return fmt.Errorf("clear own SM context owner supersession: %w", err)
	}
	result, err := owners.UpdateMany(ctx, bson.M{
		"set": p.takeoverSet, "_id": bson.M{"$ne": p.sessionOwnerID}, "supersededBy": bson.M{"$exists": false},
	}, bson.M{"$set": bson.M{"supersededBy": p.sessionOwnerID}, "$currentDate": bson.M{"supersededAt": true}})
	if err != nil {
		return fmt.Errorf("supersede previous SM context owners: %w", err)
	}
	logger.PduSessLog.Infof("Superseded %d previous SM context owner(s) of SMF Set %s", result.ModifiedCount, p.takeoverSet)
	return nil
}

// ownerUnavailable matches an owner whose heartbeat expired or whose Lease
// term was superseded by a later SMF Set leader.
func ownerUnavailable(ownerID, set string) bson.M {
	return bson.M{"_id": ownerID, "set": set, "$or": bson.A{
		bson.M{"supersededBy": bson.M{"$exists": true}},
		bson.M{"$expr": bson.M{"$lt": bson.A{"$seen", bson.M{"$subtract": bson.A{"$$NOW", takeoverOwnerExpiry.Milliseconds()}}}}},
	}}
}

// ownerLive is the complement of ownerUnavailable for an existing owner.
func ownerLive(ownerID, set string) bson.M {
	return bson.M{"_id": ownerID, "set": set, "supersededBy": bson.M{"$exists": false},
		"$expr": bson.M{"$gte": bson.A{"$seen", bson.M{"$subtract": bson.A{"$$NOW", takeoverOwnerExpiry.Milliseconds()}}}}}
}

func (p *Processor) lookupOrTakeoverSMContext(ref string) (*smf_context.SMContext, error) {
	return p.lookupOrTakeoverSMContextForReport(ref, "", nil)
}

func (p *Processor) lookupOrTakeoverSMContextForReport(ref, upf string, reportKeys []string) (*smf_context.SMContext, error) {
	if !p.canMutateSession() {
		return nil, ErrSMContextOwnershipLost
	}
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
		work, err = p.prepareSMContextTakeover(store, id.String(), upf, reportKeys)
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
		cause, sent, err := p.transferPFCPControl(store, work)
		if err != nil {
			if errors.Is(err, ErrSMContextOwnershipLost) {
				p.removePendingTakeover(work, true)
			}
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
	if !p.canMutateSession() {
		return nil, ErrSMContextOwnershipLost
	}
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
	unset := bson.M{"operation": "", "ownerId": "", "takeoverPhase": "", "takeoverEnterpriseId": ""}
	write := bson.M{"$unset": unset}
	if len(work.previous.ReportFSEIDs) != 0 {
		write["$set"] = bson.M{"reportFSEIDs": work.previous.ReportFSEIDs}
	} else {
		unset["reportFSEIDs"] = ""
	}
	if _, err := store.collection.UpdateOne(context.Background(), filter, write); err != nil {
		return err
	}
	p.removePendingTakeover(work, true)
	return fmt.Errorf("UPF rejected PFCP session takeover with cause %d", work.rejection)
}

func (p *Processor) prepareSMContextTakeover(store *mongoSMContextStore, id, upf string, reportKeys []string) (*pendingSMContextTakeover, error) {
	var doc smContextDocument
	filter := bson.M{"_id": id, "takeoverSet": p.takeoverSet, "payload": bson.M{"$exists": true}}
	if err := store.collection.FindOne(context.Background(), filter).Decode(&doc); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrSMContextNotFound
		}
		return nil, err
	}
	if doc.OwnerID == p.sessionOwnerID || !p.canRecoverTakeover(doc) ||
		doc.Generation < 1 || doc.Generation == math.MaxInt64 {
		return nil, errTakeoverUnavailable
	}
	snapshot, err := doc.snapshot(id)
	if err != nil {
		return nil, err
	}
	// A rerouted report identifies an unavailable N4 endpoint independently of
	// the owner's database heartbeat. Only the current identity can authorize
	// taking over from a live owner. The claim CAS still requires an idle session.
	reportedCurrent := doc.Operation == "" && matchesCurrentReportIdentity(snapshot.PFCPSessions[upf], upf, reportKeys)
	// MongoDB timestamps the owner heartbeat and evaluates expiry on the same
	// clock. A later SMF Set leader supersedes the owner without that wait.
	if doc.OwnerID != "" && !reportedCurrent {
		if err := store.takeoverOwners().FindOne(context.Background(), ownerUnavailable(doc.OwnerID, p.takeoverSet)).Err(); err != nil {
			if errors.Is(err, mongo.ErrNoDocuments) {
				return nil, errTakeoverOwnerLive
			}
			return nil, err
		}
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
	return &pendingSMContextTakeover{
		sm: sm, snapshot: snapshot, previous: doc, rollback: rollback,
		uncertain: doc.TakeoverEnterpriseID != 0,
	}, nil
}

func (p *Processor) canRecoverTakeover(doc smContextDocument) bool {
	if doc.Operation == "" {
		return doc.TakeoverPhase == "" && doc.TakeoverEnterpriseID == 0
	}
	if doc.OwnerID == "" {
		return false
	}
	fenced := doc.TakeoverEnterpriseID != 0 && doc.TakeoverEnterpriseID == p.takeoverEnterpriseID
	switch doc.TakeoverPhase {
	case takeoverPrepared:
		return doc.TakeoverEnterpriseID == 0 || fenced
	case takeoverSending:
		return fenced
	default:
		return false
	}
}

func (p *Processor) claimSMContextTakeover(store *mongoSMContextStore, work *pendingSMContextTakeover) error {
	if !p.canMutateSession() {
		return ErrSMContextOwnershipLost
	}
	prev, claim := work.previous, p.sessionOwnership(work.sm)
	if !p.canRecoverTakeover(prev) {
		return ErrSMContextOwnershipLost
	}
	// Match the payload as well as the generation. The prior owner can finish
	// an update in the same generation between our read and this CAS.
	previous := bson.M{"_id": prev.Ref, "takeoverSet": p.takeoverSet,
		"ownerId": prev.OwnerID, "generation": prev.Generation, "payload": prev.Payload,
		"operation": bson.M{"$exists": false}, "takeoverPhase": bson.M{"$exists": false},
		"takeoverEnterpriseId": bson.M{"$exists": false},
	}
	if prev.OwnerID == "" {
		previous["ownerId"] = bson.M{"$exists": false}
	}
	if prev.Operation != "" {
		previous["operation"], previous["takeoverPhase"] = prev.Operation, prev.TakeoverPhase
	}
	if prev.TakeoverEnterpriseID != 0 {
		previous["takeoverEnterpriseId"] = prev.TakeoverEnterpriseID
	}
	result, err := store.collection.UpdateOne(context.Background(), previous, bson.M{"$set": bson.M{
		"ownerId": claim.ownerID, "generation": claim.generation, "operation": claim.operation,
		"takeoverPhase": takeoverPrepared,
	}})
	if err != nil || result.MatchedCount != 0 {
		return err
	}
	// A retry after an ambiguous write can recognize its exact claim
	// without resetting the phase of a request that may have been sent.
	current := claim.filter(work.sm.Ref)
	current["takeoverPhase"] = bson.M{"$in": bson.A{takeoverPrepared, takeoverSending}}
	err = store.collection.FindOne(context.Background(), current).Err()
	if errors.Is(err, mongo.ErrNoDocuments) {
		return ErrSMContextOwnershipLost
	}
	return err
}

func (p *Processor) beginTakeoverSend(store *mongoSMContextStore, sm *smf_context.SMContext, reportKey string) error {
	if !p.canMutateSession() {
		return ErrSMContextOwnershipLost
	}
	filter := p.sessionOwnership(sm).filter(sm.Ref)
	filter["takeoverPhase"] = bson.M{"$in": bson.A{takeoverPrepared, takeoverSending}}
	// Persist the sending phase before changing N4 so recovery can reconcile
	// an interrupted transfer. This phase is local to the SMF implementation.
	fields := bson.M{"takeoverPhase": takeoverSending}
	if p.takeoverEnterpriseID != 0 {
		fields["takeoverEnterpriseId"] = p.takeoverEnterpriseID
	}
	write := bson.M{"$set": fields}
	if reportKey != "" {
		write["$addToSet"] = bson.M{"reportFSEIDs": reportKey}
	}
	result, err := store.collection.UpdateOne(context.Background(), filter, write)
	return ownershipUpdateResult(result, err)
}

func (p *Processor) transferPFCPControl(store *mongoSMContextStore, work *pendingSMContextTakeover) (
	cause uint8, attempted bool, err error,
) {
	sm, snapshot := work.sm, work.snapshot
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
	// TS 23.527 4.2: the Recovery Time Stamp is used for UPF restart detection.
	// Require the snapshot's original UPF epoch for takeover.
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
	if addr == nil || addr.IsUnspecified() {
		return 0, false, errors.New("local CP F-SEID address is unavailable")
	}
	var ipv6 net.IP
	if addr.To4() == nil {
		ipv6 = addr
	}
	ies := []*ie.IE{ie.NewFSEID(session.LocalSEID, addr.To4(), ipv6)}
	config := p.Config().Configuration.PFCP
	if !config.UsesSSET() {
		// TS 29.244 5.22.3 (3): MPAS changes the controlling association's Node ID.
		nodeID := ie.NewNodeIDHeuristic(config.NodeID)
		if nodeID == nil {
			return 0, false, errors.New("local PFCP Node ID is unavailable")
		}
		ies = append(ies, nodeID)
	}
	if p.takeoverEnterpriseID != 0 {
		ies = append(ies, newTakeoverGenerationIE(p.takeoverEnterpriseID, sm.OwnershipGeneration))
	}
	req := message.NewSessionModificationRequest(0, 0, session.RemoteSEID, 0, 0, ies...)
	if err := p.beginTakeoverSend(store, sm, reportIdentityKey(nodeIP.String(), addr, session.LocalSEID)); err != nil {
		return 0, false, err
	}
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
		if enterprise := p.takeoverEnterpriseID; enterprise != 0 &&
			!hasTakeoverGeneration(reply.IEs, enterprise, sm.OwnershipGeneration) {
			return 0, true, errors.New("UPF did not confirm the PFCP takeover generation")
		}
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
