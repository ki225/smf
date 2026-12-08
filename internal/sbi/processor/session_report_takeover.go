package processor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/smf/internal/logger"
)

func reportIdentityKey(upf string, ip net.IP, seid uint64) string {
	address, ok := netip.AddrFromSlice(ip)
	address = address.Unmap()
	if !ok || address.IsUnspecified() || address.IsMulticast() || ip.Equal(net.IPv4bcast) || seid == 0 {
		return ""
	}
	return fmt.Sprintf("%s/%s/%016x", upf, address, seid)
}

func matchesCurrentReportIdentity(session smf_context.PFCPSessionSnapshot, upf string, keys []string) bool {
	return session.RemoteSEID != 0 && slices.Contains(keys, reportIdentityKey(upf, session.CPAddress, session.LocalSEID))
}

func snapshotReportKeys(snapshot smf_context.SMContextSnapshot) []string {
	var keys []string
	for upf, session := range snapshot.PFCPSessions {
		if session.RemoteSEID == 0 {
			continue
		}
		current := reportIdentityKey(upf, session.CPAddress, session.LocalSEID)
		if current != "" {
			keys = append(keys, current)
		}
		if previous := session.PreviousCPFSEID; previous != nil {
			if key := reportIdentityKey(upf, previous.IP, previous.SEID); key != "" && key != current {
				keys = append(keys, key)
			}
		}
	}
	return keys
}

// Match the UDP source against a configured and associated UPF independently
// of the SMF address carried in the old CP F-SEID.
func associatedReportUPF(remote *net.UDPAddr) string {
	if remote == nil {
		return ""
	}
	upi := smf_context.GetUserPlaneInformation()
	if upi == nil {
		return ""
	}
	upi.Mu.RLock()
	defer upi.Mu.RUnlock()
	var result string
	for _, node := range upi.UPFs {
		upf := node.UPF
		if upf == nil || !upf.MatchesPFCPSource(remote.IP) || upf.IsAssociated() != nil {
			continue
		}
		if result != "" {
			return "" // conflicting UPF addresses cannot identify a session safely
		}
		result = upf.NodeID.ResolveNodeIdToIp().String()
	}
	return result
}

func (s *mongoSMContextStore) findReportContext(set string, keys []string) (smContextDocument, error) {
	ctx := context.Background()
	cursor, err := s.collection.Find(ctx, bson.M{
		"takeoverSet": set, "reportFSEIDs": bson.M{"$in": keys}, "payload": bson.M{"$exists": true},
	}, options.Find().SetLimit(2))
	if err != nil {
		return smContextDocument{}, err
	}
	defer cursor.Close(ctx)
	if !cursor.Next(ctx) {
		if err := cursor.Err(); err != nil {
			return smContextDocument{}, err
		}
		return smContextDocument{}, ErrSMContextNotFound
	}
	var doc smContextDocument
	if err := cursor.Decode(&doc); err != nil {
		return doc, err
	}
	if cursor.Next(ctx) {
		return doc, errors.New("old CP F-SEID resolves to multiple SM contexts")
	}
	return doc, cursor.Err()
}

// The UPF still sends ordinary reports to the shared VIP and uses the previous
// CP SEID until it receives a Session Modification from the replacement SMF.
func (p *Processor) handleReportAtSharedVIP(
	request *message.SessionReportRequest, remote *net.UDPAddr,
) (uint8, uint64, []*ie.IE) {
	upf := associatedReportUPF(remote)
	if upf == "" {
		return ie.CauseNoEstablishedPFCPAssociation, 0, nil
	}
	key := reportIdentityKey(upf, smf_context.GetSelf().ExternalIP(), request.SEID())
	if key == "" {
		return ie.CauseSessionContextNotFound, 0, nil
	}
	if cause, ies := validateSessionReportIEs(request); cause != ie.CauseRequestAccepted {
		return cause, 0, ies
	}
	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok {
		return ie.CauseSystemFailure, 0, nil
	}
	doc, err := store.findReportContext(p.takeoverSet, []string{key})
	if errors.Is(err, ErrSMContextNotFound) {
		return ie.CauseSessionContextNotFound, 0, nil
	}
	if err != nil {
		logger.PfcpLog.Warnf("Look up PFCP Session Report at the shared VIP: %v", err)
		return ie.CauseSystemFailure, 0, nil
	}
	snapshot, err := doc.snapshot(doc.Ref)
	if err != nil {
		return ie.CauseSystemFailure, 0, nil
	}
	session, found := snapshot.PFCPSessions[upf]
	if !found || session.RemoteSEID == 0 {
		return ie.CauseSessionContextNotFound, 0, nil
	}
	// A report at the original address does not show that its former owner is
	// unavailable. Keep the normal ownership and recovery-generation checks.
	sm, err := p.lookupOrTakeoverSMContext(snapshot.Ref)
	if errors.Is(err, ErrSMContextNotFound) {
		return ie.CauseSessionContextNotFound, 0, nil
	}
	if err != nil || sm == nil {
		return ie.CauseSystemFailure, session.RemoteSEID, nil
	}
	sm.SMLock.Lock()
	defer sm.SMLock.Unlock()
	current := sm.PFCPContext[upf]
	if current == nil || current.RemoteSEID != session.RemoteSEID {
		return ie.CauseSystemFailure, session.RemoteSEID, nil
	}
	return p.processSessionReportLocked(sm, request, current.LocalSEID, remote)
}

// TS 29.244 5.22.3 (5): the receiving SMF takes control of a rerouted
// session identified by its old CP F-SEID, or redirects to another SMF in the set.
func (p *Processor) handleReroutedSessionReport(
	request *message.SessionReportRequest, remote *net.UDPAddr,
) (uint8, uint64, []*ie.IE) {
	upf := associatedReportUPF(remote)
	if upf == "" {
		return ie.CauseNoEstablishedPFCPAssociation, 0, nil
	}
	if request.OldCPFSEID == nil {
		return ie.CauseConditionalIEMissing, 0, []*ie.IE{ie.NewOffendingIE(ie.FSEID)}
	}
	old, err := request.OldCPFSEID.FSEID()
	var keys []string
	if err == nil {
		for _, ip := range []net.IP{old.IPv4Address, old.IPv6Address} {
			if key := reportIdentityKey(upf, ip, old.SEID); key != "" {
				keys = append(keys, key)
			}
		}
	}
	if len(keys) == 0 {
		return ie.CauseMandatoryIEIncorrect, 0, []*ie.IE{ie.NewOffendingIE(ie.FSEID)}
	}
	if cause, ies := validateSessionReportIEs(request); cause != ie.CauseRequestAccepted {
		return cause, 0, ies
	}

	store, ok := p.smContextStore.(*mongoSMContextStore)
	if !ok {
		return ie.CauseServiceNotSupported, 0, nil
	}
	doc, err := store.findReportContext(p.takeoverSet, keys)
	if errors.Is(err, ErrSMContextNotFound) {
		return ie.CauseSessionContextNotFound, 0, nil
	}
	if err != nil {
		logger.PfcpLog.Warnf("Look up old CP F-SEID: %v", err)
		return ie.CauseSystemFailure, 0, nil
	}
	snapshot, err := doc.snapshot(doc.Ref)
	if err != nil {
		return ie.CauseSystemFailure, 0, nil
	}
	pfcp, found := snapshot.PFCPSessions[upf]
	if !found || pfcp.RemoteSEID == 0 {
		return ie.CauseSessionContextNotFound, 0, nil
	}
	redirect, err := p.reportRedirect(store, doc, pfcp, old.IPv4Address, old.IPv6Address)
	if err != nil {
		return ie.CauseSystemFailure, pfcp.RemoteSEID, nil
	}
	if redirect != nil {
		return ie.CauseRedirectionRequested, pfcp.RemoteSEID, []*ie.IE{redirect}
	}

	sm, err := p.lookupOrTakeoverSMContextForReport(snapshot.Ref, upf, keys)
	if errors.Is(err, ErrSMContextNotFound) {
		return ie.CauseSessionContextNotFound, 0, nil
	}
	if errors.Is(err, ErrSMContextOwnershipLost) || errors.Is(err, errTakeoverUnavailable) {
		// Another SMF may have completed takeover after our initial lookup.
		if current, lookupErr := store.findReportContext(p.takeoverSet, keys); lookupErr == nil {
			if latest, decodeErr := current.snapshot(current.Ref); decodeErr == nil {
				pfcp := latest.PFCPSessions[upf]
				if redirect, _ := p.reportRedirect(store, current, pfcp, old.IPv4Address, old.IPv6Address); redirect != nil {
					return ie.CauseRedirectionRequested, pfcp.RemoteSEID, []*ie.IE{redirect}
				}
			}
		}
	}
	if err != nil || sm == nil {
		logger.PfcpLog.Warnf("Restore SM context for rerouted PFCP Session Report: %v", err)
		return ie.CauseSystemFailure, pfcp.RemoteSEID, nil
	}
	sm.SMLock.Lock()
	defer sm.SMLock.Unlock()
	session := sm.PFCPContext[upf]
	if session == nil || session.RemoteSEID != pfcp.RemoteSEID {
		return ie.CauseSystemFailure, pfcp.RemoteSEID, nil
	}
	localIP := smf_context.GetSelf().ExternalIP()
	if reportIdentityKey(upf, localIP, session.LocalSEID) == "" {
		return ie.CauseSystemFailure, session.RemoteSEID, nil
	}
	cause, seid, ies := p.processSessionReportLocked(sm, request, session.LocalSEID, remote)
	if cause != ie.CauseRequestAccepted {
		return cause, seid, ies
	}
	v4, v6 := reportAddressFields(localIP)
	return cause, seid, []*ie.IE{ie.NewFSEID(session.LocalSEID, v4, v6)}
}

func (p *Processor) reportRedirect(
	store *mongoSMContextStore, doc smContextDocument, pfcp smf_context.PFCPSessionSnapshot, oldV4, oldV6 net.IP,
) (*ie.IE, error) {
	target := pfcp.CPAddress
	if doc.OwnerID == "" || doc.OwnerID == p.sessionOwnerID || doc.TakeoverPhase != "" ||
		pfcp.RemoteSEID == 0 || target == nil || target.Equal(oldV4) || target.Equal(oldV6) ||
		target.Equal(smf_context.GetSelf().ExternalIP()) {
		return nil, nil
	}
	live := bson.M{"_id": doc.OwnerID, "set": p.takeoverSet,
		"$expr": bson.M{"$gte": bson.A{"$seen", bson.M{"$subtract": bson.A{"$$NOW", takeoverOwnerExpiry.Milliseconds()}}}}}
	if err := store.takeoverOwners().FindOne(context.Background(), live).Err(); err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, nil
		}
		return nil, err
	}
	v4, v6 := reportAddressFields(target)
	return ie.NewAlternativeSMFIPAddress(v4, v6), nil
}

func reportAddressFields(ip net.IP) (v4, v6 net.IP) {
	if v4 = ip.To4(); v4 == nil {
		v6 = ip.To16()
	}
	return v4, v6
}
