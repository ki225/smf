package processor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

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

// The address in the old CP F-SEID identifies a former SMF. Independently
// authenticate the UDP peer as one configured and associated UPF.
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
	if request.ReportType == nil {
		return ie.CauseMandatoryIEMissing, 0, []*ie.IE{ie.NewOffendingIE(ie.ReportType)}
	}
	if _, err := request.ReportType.ReportType(); err != nil {
		return ie.CauseMandatoryIEIncorrect, 0, []*ie.IE{ie.NewOffendingIE(ie.ReportType)}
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
	if doc.OwnerID != "" && doc.OwnerID != p.sessionOwnerID && doc.Operation == "" {
		live := bson.M{"_id": doc.OwnerID, "set": p.takeoverSet,
			"$expr": bson.M{"$gte": bson.A{"$seen", bson.M{"$subtract": bson.A{"$$NOW", takeoverOwnerExpiry.Milliseconds()}}}}}
		err := store.takeoverOwners().FindOne(context.Background(), live).Err()
		switch {
		case err == nil:
			return redirectSessionReport(pfcp, old.IPv4Address, old.IPv6Address)
		case !errors.Is(err, mongo.ErrNoDocuments):
			return ie.CauseSystemFailure, pfcp.RemoteSEID, nil
		}
	}

	sm, err := p.lookupOrTakeoverSMContext(snapshot.Ref)
	if errors.Is(err, ErrSMContextNotFound) {
		return ie.CauseSessionContextNotFound, 0, nil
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
	cause, seid := p.processSessionReportLocked(sm, request, session.LocalSEID, remote)
	if cause != ie.CauseRequestAccepted {
		return cause, seid, nil
	}
	v4, v6 := reportAddressFields(localIP)
	return cause, seid, []*ie.IE{ie.NewFSEID(session.LocalSEID, v4, v6)}
}

func redirectSessionReport(pfcp smf_context.PFCPSessionSnapshot, oldV4, oldV6 net.IP) (uint8, uint64, []*ie.IE) {
	target := pfcp.CPAddress
	if target == nil || target.Equal(oldV4) || target.Equal(oldV6) || target.Equal(smf_context.GetSelf().ExternalIP()) {
		// The currently recorded owner may still be active in MongoDB while
		// its N4 path is unavailable. Do not redirect back to the failed address.
		return ie.CauseSystemFailure, pfcp.RemoteSEID, nil
	}
	v4, v6 := reportAddressFields(target)
	return ie.CauseRedirectionRequested, pfcp.RemoteSEID, []*ie.IE{ie.NewAlternativeSMFIPAddress(v4, v6)}
}

func reportAddressFields(ip net.IP) (v4, v6 net.IP) {
	if v4 = ip.To4(); v4 == nil {
		v6 = ip.To16()
	}
	return v4, v6
}
