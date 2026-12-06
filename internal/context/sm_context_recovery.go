package context

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"
	"time"

	"github.com/free5gc/openapi/models"
)

// SMContextRecoverySnapshot stores the active single-UPF datapath separately
// from the identifiers in older snapshots. All references use stable IDs.
type SMContextRecoverySnapshot struct {
	CreateData   *models.Smf_PDUSess_SmContextCreateData
	Selection    *UPFSelectionParams
	RecoveryTime time.Time
	Paths        map[int64]recoveryPath
	PDRs         map[uint16]*PDR
	// The UPF UUID is local to an SMF. Store the rule IDs without that UUID.
	AMBRQER uint32
	UPFID   string
	URRs    map[uint32]*UrrEntry
	State   recoverySessionState
}

// InheritRecoverySubscription carries the original UDM bookkeeping through the
// snapshot write that precedes local publication.
func (data *SMContextRecoverySnapshot) InheritRecoverySubscription(previous *SMContextRecoverySnapshot) {
	data.State.SdmCounted = previous.State.SdmCounted
	data.State.SDMSubscriptionID = previous.State.SDMSubscriptionID
}

type recoveryPath struct {
	Uplink, Downlink recoveryTunnel
	Default, GBRFlow bool
	Destination      Destination
}

type recoveryTunnel struct {
	TEID       uint32
	PDR        uint16
	Additional []uint16
}

type recoveryPCCRule struct {
	Rule   PCCRule
	PathID int64
}

type recoverySessionState struct {
	Pei, CommunicationPrefix, BSFBindingID, SDMSubscriptionID string
	UnauthenticatedSupi, UeCmRegistered, SdmCounted           bool
	AMF, PCF, CHF, UDM                                        models.Nrf_NFDisc_NFProfile
	DNNConfiguration                                          models.Udm_SDM_DnnConfiguration
	UpSecurity                                                *models.UpSecurity
	IntegrityUL, IntegrityDL                                  models.Smf_PDUSess_MaxIntegrityProtectedDataRate
	Pti, EstablishmentCause                                   uint8
	AlwaysOn                                                  bool
	PCO                                                       *ProtocolConfigurationOptions
	SelectedSessionRule                                       string
	SessionRules                                              map[string]*SessionRule
	PCCRules                                                  map[string]recoveryPCCRule
	TrafficControlDatas                                       map[string]*TrafficControlData
	QosDatas                                                  map[string]*models.Pcf_SMPolCtrl_QosData
	ChargingData                                              map[string]*models.Pcf_SMPolCtrl_ChargingData
	AdditionalQosFlows                                        map[uint8]*QoSFlow
	QosDataToQFI, QoSRuleIDs, PacketFilterIDs                 map[string]uint8
	UpPathEarly, UpPathLate                                   map[string]*EventExposureNotification
	QerUpfMap                                                 map[string]uint32
	UrrIDs                                                    map[UrrType]uint32
	ChargingID, ChargingInvocation, ChargingUsedUnit          int32
	ChargingInfo                                              map[uint32]*ChargingInfo
	RequestedUnit                                             uint64
	UrrReportTime                                             time.Duration
	UrrReportThreshold                                        uint64
	UrrReports                                                []UsageReport
}

func (sm *SMContext) recoverySnapshot() *SMContextRecoverySnapshot {
	if sm.State() != Active || sm.Smf_PDUSess_SmContextCreateData == nil ||
		sm.Tunnel == nil || sm.SelectedUPF == nil || sm.SelectedUPF.UPF == nil ||
		sm.SelectionParam == nil || len(sm.PFCPContext) != 1 || sm.NrdcIndicator ||
		(sm.DCTunnel != nil && len(sm.DCTunnel.DataPathPool) != 0) ||
		sm.IndirectForwardingTunnel != nil || sm.T3591 != nil || sm.T3592 != nil ||
		len(sm.failedQosFlows) != 0 || len(sm.DataPathToBeRemoved) != 0 || len(sm.DCPCCRules) != 0 {
		return nil
	}
	sm.chargingMu.Lock()
	defer sm.chargingMu.Unlock()
	if sm.chargingUpdateRequest != nil || sm.chargingReleaseRequested {
		return nil
	}
	upf := sm.SelectedUPF.UPF
	ip := upf.NodeID.ResolveNodeIdToIp().String()
	pfcp := sm.PFCPContext[ip]
	if pfcp == nil || pfcp.RemoteSEID == 0 || upf.RecoveryTimeStamp().IsZero() {
		return nil
	}
	for _, pdr := range pfcp.PDRs {
		if pdr == nil || pdr.FAR == nil || pdr.FAR.PeerUPF != nil {
			return nil
		}
	}
	paths := make(map[int64]recoveryPath, len(sm.Tunnel.DataPathPool))
	for id, path := range sm.Tunnel.DataPathPool {
		if !path.Activated || path.FirstDPNode == nil || path.FirstDPNode.UPF != upf ||
			path.FirstDPNode.Next() != nil || path.FirstDPNode.IsBranchingPoint ||
			path.HasBranchingPoint || path.FirstDPNode.Prev() != nil {
			return nil
		}
		ul, okUL := snapshotRecoveryTunnel(path.FirstDPNode.UpLinkTunnel, pfcp.PDRs)
		dl, okDL := snapshotRecoveryTunnel(path.FirstDPNode.DownLinkTunnel, pfcp.PDRs)
		if !okUL || !okDL {
			return nil
		}
		paths[id] = recoveryPath{Uplink: ul, Downlink: dl, Default: path.IsDefaultPath,
			GBRFlow: path.GBRFlow, Destination: path.Destination}
	}
	if sm.Tunnel.DataPathPool.GetDefaultPath() == nil {
		return nil
	}
	pcc := make(map[string]recoveryPCCRule, len(sm.PCCRules))
	for id, rule := range sm.PCCRules {
		entry := recoveryPCCRule{Rule: *rule}
		entry.Rule.Datapath = nil
		if rule.Datapath != nil {
			entry.PathID = rule.Datapath.PathID
			if sm.Tunnel.DataPathPool[entry.PathID] != rule.Datapath {
				return nil
			}
		}
		pcc[id] = entry
	}
	charging := make(map[uint32]*ChargingInfo, len(sm.ChargingInfo))
	for id, info := range sm.ChargingInfo {
		if info == nil || info.VolumeLimitExpiryTimer != nil || info.EventLimitExpiryTimer != nil {
			return nil
		}
		copy := *info
		copy.UpfId = ""
		charging[id] = &copy
	}
	for _, flow := range sm.AdditionalQosFlows {
		if flow == nil || flow.previousQoSProfile != nil {
			return nil
		}
	}
	var subscriptionID string
	if sm.SdmCounted && GetSelf().Ues != nil {
		subscriptionID = GetSelf().Ues.GetSubscriptionId(sm.Supi)
	}
	sm.UrrTableMutex.RLock()
	defer sm.UrrTableMutex.RUnlock()
	return &SMContextRecoverySnapshot{
		CreateData: sm.Smf_PDUSess_SmContextCreateData, Selection: sm.SelectionParam,
		RecoveryTime: upf.RecoveryTimeStamp(), Paths: paths, PDRs: pfcp.PDRs,
		AMBRQER: sm.AMBRQerMap[upf.GetUUID()], UPFID: upf.UUID(), URRs: sm.UrrTable[upf.UUID()],
		State: recoverySessionState{
			Pei: sm.Pei, UnauthenticatedSupi: sm.UnauthenticatedSupi, UeCmRegistered: sm.UeCmRegistered,
			SdmCounted: sm.SdmCounted, SDMSubscriptionID: subscriptionID, CommunicationPrefix: sm.CommunicationClientApiPrefix,
			AMF: sm.AMFProfile, PCF: sm.SelectedPCFProfile, CHF: sm.SelectedCHFProfile, UDM: sm.SelectedUDMProfile,
			BSFBindingID:     sm.BSFBindingID,
			DNNConfiguration: sm.DnnConfiguration, UpSecurity: sm.UpSecurity,
			IntegrityUL: sm.MaximumDataRatePerUEForUserPlaneIntegrityProtectionForUpLink,
			IntegrityDL: sm.MaximumDataRatePerUEForUserPlaneIntegrityProtectionForDownLink,
			Pti:         sm.Pti, EstablishmentCause: sm.EstAcceptCause5gSMValue, AlwaysOn: sm.AlwaysOnPDUSessionRequested,
			PCO: sm.ProtocolConfigurationOptions, SelectedSessionRule: sm.SelectedSessionRuleID,
			SessionRules: sm.SessionRules, PCCRules: pcc, TrafficControlDatas: sm.TrafficControlDatas,
			QosDatas: sm.QosDatas, ChargingData: sm.ChargingData, AdditionalQosFlows: sm.AdditionalQosFlows,
			QosDataToQFI: sm.qosDataToQFI, QoSRuleIDs: sm.PCCRuleIDToQoSRuleID, PacketFilterIDs: sm.PacketFilterIDToNASPFID,
			UpPathEarly: sm.UpPathChgEarlyNotification, UpPathLate: sm.UpPathChgLateNotification,
			QerUpfMap: sm.QerUpfMap, UrrIDs: sm.UrrIdMap, UrrReportTime: sm.UrrReportTime,
			UrrReportThreshold: sm.UrrReportThreshold, UrrReports: sm.UrrReports,
			ChargingID: sm.ChargingID, ChargingInvocation: sm.chargingInvocationSequenceNumber,
			ChargingUsedUnit: sm.chargingUsedUnitSequenceNumber, ChargingInfo: charging, RequestedUnit: sm.RequestedUnit,
		},
	}
}

func snapshotRecoveryTunnel(tunnel *GTPTunnel, pdrs map[uint16]*PDR) (recoveryTunnel, bool) {
	if tunnel == nil || tunnel.PDR == nil || pdrs[tunnel.PDR.PDRID] != tunnel.PDR || len(tunnel.RetiringPDRs) != 0 {
		return recoveryTunnel{}, false
	}
	result := recoveryTunnel{TEID: tunnel.TEID, PDR: tunnel.PDR.PDRID}
	for _, pdr := range tunnel.AdditionalPDRs {
		if pdr == nil || pdrs[pdr.PDRID] != pdr {
			return recoveryTunnel{}, false
		}
		result.Additional = append(result.Additional, pdr.PDRID)
	}
	return result, true
}

// PrepareSMContextRecovery reconstructs the datapath and reserves its resources
// before publishing the context. The rollback is only used before N4 takeover.
// The caller holds the user-plane topology read lock.
func PrepareSMContextRecovery(snapshot *SMContextSnapshot, upi *UserPlaneInformation) (
	*SMContext, func(), error,
) {
	data := snapshot.Recovery
	if data == nil || data.CreateData == nil || data.Selection == nil || snapshot.State != Active {
		return nil, nil, errors.New("snapshot has no recoverable active context")
	}
	ip := snapshot.UEIP.To4()
	node := upi.UPFs[snapshot.SelectedUPF]
	if ip == nil || node == nil || node.UPF == nil {
		return nil, nil, errors.New("persisted UE IP or UPF is unavailable")
	}
	upf := node.UPF
	nodeIP := upf.NodeID.ResolveNodeIdToIp().String()
	pfcp, found := snapshot.PFCPSessions[nodeIP]
	if !found || pfcp.RemoteSEID == 0 || len(snapshot.PFCPSessions) != 1 ||
		upf.AssociationState() != AssociationEstablished ||
		!upf.RecoveryTimeStamp().Equal(data.RecoveryTime) {
		return nil, nil, errors.New("persisted PFCP session is unavailable on this UPF association")
	}
	sm := newSMContext(snapshot.SUPI, snapshot.PDUSessionID, snapshot.Ref)
	sm.Smf_PDUSess_SmContextCreateData = data.CreateData
	sm.DNNInfo = RetrieveDnnInformation(snapshot.SNSSAI, snapshot.DNN)
	if sm.DNNInfo == nil {
		return nil, nil, errors.New("persisted DNN and S-NSSAI are not configured")
	}
	sm.PDUAddress, sm.UseStaticIP, sm.SelectedUPF = ip, snapshot.UseStaticIP, node
	sm.SelectionParam, sm.SelectedPDUSessionType = data.Selection, snapshot.SessionType
	sm.UpCnxState, sm.SmStatusNotifyUri = snapshot.UpCnxState, snapshot.SMStatusNotifyURI
	sm.SMPolicyID, sm.ChargingDataRef = snapshot.SMPolicyID, snapshot.ChargingDataRef
	sm.Tunnel.ANInformation.IPAddress, sm.Tunnel.ANInformation.TEID = snapshot.ANIP, snapshot.ANTEID
	sm.SetState(Active)
	sm.PFCPContext[nodeIP] = &PFCPSessionContext{
		NodeID: upf.NodeID, LocalSEID: AllocateLocalSEID(), RemoteSEID: pfcp.RemoteSEID,
		PDRs: data.PDRs, chosenFTEIDs: pfcp.ChosenFTEIDs, trafficEndpoints: pfcp.TrafficEndpoints,
	}
	if pfcp.CPAddress != nil {
		sm.PFCPContext[nodeIP].PreviousCPFSEID = &FSEID{IP: pfcp.CPAddress, SEID: pfcp.LocalSEID}
	}
	if err := restoreRecoveryPaths(sm, upf, data); err != nil {
		return nil, nil, err
	}
	if err := restoreRecoveryState(sm, upf, data); err != nil {
		return nil, nil, err
	}
	undo, err := reserveRecoveryResources(sm, upf, snapshot)
	if err != nil {
		return nil, nil, err
	}
	return sm, undo, nil
}

func restoreRecoveryPaths(sm *SMContext, upf *UPF, data *SMContextRecoverySnapshot) error {
	ids := newRecoverableIDs(1, math.MaxInt32)
	sm.Tunnel.PathIDGenerator = ids
	defaultPaths := 0
	for id, path := range data.Paths {
		if !ids.use(id) {
			return fmt.Errorf("invalid datapath ID %d", id)
		}
		node := NewDataPathNode()
		node.UPF = upf
		if err := restoreRecoveryTunnel(node.UpLinkTunnel, node, path.Uplink, data.PDRs); err != nil {
			return err
		}
		if err := restoreRecoveryTunnel(node.DownLinkTunnel, node, path.Downlink, data.PDRs); err != nil {
			return err
		}
		sm.Tunnel.DataPathPool[id] = &DataPath{PathID: id, Activated: true, FirstDPNode: node,
			IsDefaultPath: path.Default, GBRFlow: path.GBRFlow, Destination: path.Destination}
		if path.Default {
			defaultPaths++
		}
	}
	if defaultPaths != 1 {
		return errors.New("expected one default datapath")
	}
	return nil
}

func restoreRecoveryState(sm *SMContext, upf *UPF, data *SMContextRecoverySnapshot) error {
	saved := &data.State
	sm.Pei, sm.UnauthenticatedSupi, sm.UeCmRegistered = saved.Pei, saved.UnauthenticatedSupi, saved.UeCmRegistered
	sm.CommunicationClientApiPrefix, sm.BSFBindingID = saved.CommunicationPrefix, saved.BSFBindingID
	sm.AMFProfile, sm.SelectedPCFProfile, sm.SelectedCHFProfile = saved.AMF, saved.PCF, saved.CHF
	sm.SelectedUDMProfile = saved.UDM
	sm.DnnConfiguration, sm.UpSecurity = saved.DNNConfiguration, saved.UpSecurity
	sm.MaximumDataRatePerUEForUserPlaneIntegrityProtectionForUpLink = saved.IntegrityUL
	sm.MaximumDataRatePerUEForUserPlaneIntegrityProtectionForDownLink = saved.IntegrityDL
	sm.Pti, sm.EstAcceptCause5gSMValue, sm.AlwaysOnPDUSessionRequested = saved.Pti, saved.EstablishmentCause, saved.AlwaysOn
	if saved.PCO != nil {
		sm.ProtocolConfigurationOptions = saved.PCO
	}
	sm.SelectedSessionRuleID = saved.SelectedSessionRule
	maps.Copy(sm.SessionRules, saved.SessionRules)
	maps.Copy(sm.TrafficControlDatas, saved.TrafficControlDatas)
	maps.Copy(sm.AdditionalQosFlows, saved.AdditionalQosFlows)
	maps.Copy(sm.QosDatas, saved.QosDatas)
	sm.ChargingData = saved.ChargingData
	for id, entry := range saved.PCCRules {
		rule := entry.Rule
		if entry.PathID != 0 {
			rule.Datapath = sm.Tunnel.DataPathPool[entry.PathID]
			if rule.Datapath == nil {
				return fmt.Errorf("missing datapath for PCC rule %s", id)
			}
		}
		sm.PCCRules[id] = &rule
	}
	maps.Copy(sm.PCCRuleIDToQoSRuleID, saved.QoSRuleIDs)
	maps.Copy(sm.PacketFilterIDToNASPFID, saved.PacketFilterIDs)
	maps.Copy(sm.qosDataToQFI, saved.QosDataToQFI)
	maps.Copy(sm.UpPathChgEarlyNotification, saved.UpPathEarly)
	maps.Copy(sm.UpPathChgLateNotification, saved.UpPathLate)

	qosRules, filters, flows := newRecoverableIDs(1, 255), newRecoverableIDs(1, 255), newRecoverableIDs(2, 63)
	qosRules.use(int64(sm.defRuleID))
	for _, id := range saved.QoSRuleIDs {
		qosRules.use(int64(id))
	}
	for _, id := range saved.PacketFilterIDs {
		filters.use(int64(id))
	}
	for _, id := range saved.QosDataToQFI {
		flows.use(int64(id))
	}
	for id := range saved.AdditionalQosFlows {
		flows.use(int64(id))
	}
	sm.QoSRuleIDGenerator, sm.PacketFilterIDGenerator, sm.QFIGenerator = qosRules, filters, flows

	if data.AMBRQER != 0 {
		sm.AMBRQerMap[upf.GetUUID()] = data.AMBRQER
	}
	for qfi := uint8(1); qfi <= 63; qfi++ {
		if id := saved.QerUpfMap[fmt.Sprintf("%s:%d", data.UPFID, qfi)]; id != 0 {
			sm.QerUpfMap[getQosIdKey(upf.GetUUID(), qfi)] = id
		}
	}
	maps.Copy(sm.UrrIdMap, saved.UrrIDs)
	urrIDs := newRecoverableIDs(1, math.MaxUint32)
	for _, id := range sm.UrrIdMap {
		urrIDs.use(int64(id))
	}
	for id, entry := range data.URRs {
		if entry == nil || entry.Rule == nil || entry.Rule.URRID != id {
			return fmt.Errorf("invalid persisted URR %d", id)
		}
		entry.Rule.recovered = true
		urrIDs.use(int64(id))
	}
	sm.UrrIDGenerator = urrIDs
	if data.URRs != nil {
		sm.UrrTable[upf.UUID()] = data.URRs
	}
	sm.UrrReportTime, sm.UrrReportThreshold = saved.UrrReportTime, saved.UrrReportThreshold
	sm.UrrReports = saved.UrrReports
	for i := range sm.UrrReports {
		sm.UrrReports[i].UpfId = upf.UUID()
	}
	sm.ChargingID, sm.RequestedUnit = saved.ChargingID, saved.RequestedUnit
	sm.chargingInvocationSequenceNumber, sm.chargingUsedUnitSequenceNumber = saved.ChargingInvocation, saved.ChargingUsedUnit
	for id, info := range saved.ChargingInfo {
		if info == nil || info.VolumeLimitExpiryTimer != nil || info.EventLimitExpiryTimer != nil {
			return fmt.Errorf("invalid charging info for URR %d", id)
		}
		info.UpfId = upf.UUID()
		sm.ChargingInfo[id] = info
	}
	return nil
}

func restoreRecoveryTunnel(tunnel *GTPTunnel, node *DataPathNode, saved recoveryTunnel, pdrs map[uint16]*PDR) error {
	tunnel.TEID, tunnel.DestEndPoint, tunnel.PDR = saved.TEID, node, pdrs[saved.PDR]
	if tunnel.PDR == nil {
		return fmt.Errorf("missing tunnel PDR %d", saved.PDR)
	}
	for _, id := range saved.Additional {
		if pdrs[id] == nil {
			return fmt.Errorf("missing additional tunnel PDR %d", id)
		}
		tunnel.AdditionalPDRs = append(tunnel.AdditionalPDRs, pdrs[id])
	}
	return nil
}

var recoveryPublishMu sync.Mutex

// PublishRecoveredSMContext makes the restored state visible to SBI and N4.
func PublishRecoveredSMContext(sm *SMContext, snapshot *SMContextSnapshot) error {
	recoveryPublishMu.Lock()
	defer recoveryPublishMu.Unlock()
	key := canonicalName(sm.Identifier, sm.PDUSessionID)
	if _, loaded := canonicalRef.LoadOrStore(key, sm.Ref); loaded {
		return errors.New("a local context already owns this PDU session identity")
	}
	if saved := snapshot.Recovery.State; saved.SdmCounted && GetSelf().Ues != nil {
		GetSelf().Ues.IncrementPduSessionCount(sm.Supi)
		if GetSelf().Ues.GetSubscriptionId(sm.Supi) == "" {
			GetSelf().Ues.SetSubscriptionId(sm.Supi, saved.SDMSubscriptionID)
		}
		sm.SdmCounted = true
	}
	for _, session := range sm.PFCPContext {
		seidSMContextMap.Store(session.LocalSEID, sm)
	}
	smContextPool.Store(sm.Ref, sm)
	return nil
}

func reserveRecoveryResources(sm *SMContext, upf *UPF, snapshot *SMContextSnapshot) (func(), error) {
	ipPool := findPoolByAddr(sm.SelectedUPF, sm.PDUAddress, sm.UseStaticIP)
	if ipPool == nil || ipPool.Allocate(sm.PDUAddress) == nil {
		return nil, fmt.Errorf("persisted UE IP %s is unavailable", sm.PDUAddress)
	}
	undo := []func(){func() { ipPool.Release(sm.PDUAddress) }}
	rollback := func() {
		for _, release := range slices.Backward(undo) {
			release()
		}
	}
	teids, ok := TeidGenerator.(*recoverableIDs)
	if !ok {
		rollback()
		return nil, errors.New("TEID allocator does not support restoring IDs")
	}
	sm.LocalULTeid, sm.LocalDLTeid = snapshot.LocalULTEID, snapshot.LocalDLTEID
	sm.LocalULTeidForSplitPDUSession, sm.LocalDLTeidForSplitPDUSession = snapshot.LocalSplitULTEID, snapshot.LocalSplitDLTEID
	for _, id := range []uint32{sm.LocalULTeid, sm.LocalDLTeid, sm.LocalULTeidForSplitPDUSession, sm.LocalDLTeidForSplitPDUSession} {
		if !teids.use(int64(id)) {
			rollback()
			return nil, fmt.Errorf("persisted TEID %d is unavailable", id)
		}
		undo = append(undo, func() { teids.FreeID(int64(id)) })
	}
	if err := reserveRecoveryRules(upf, snapshot.Recovery.PDRs, snapshot.Recovery.URRs, &undo); err != nil {
		rollback()
		return nil, err
	}
	return rollback, nil
}

func reserveRecoveryRule[K ~uint8 | ~uint16 | ~uint32, V any](
	name string, id K, rule *V, ids *recoverableIDs, rules *sync.Map, undo *[]func(),
) error {
	if ids != nil && !ids.use(int64(id)) {
		return fmt.Errorf("persisted %s %d is unavailable", name, id)
	}
	if _, occupied := rules.LoadOrStore(id, rule); occupied {
		if ids != nil {
			ids.FreeID(int64(id))
		}
		return fmt.Errorf("persisted %s %d already exists", name, id)
	}
	*undo = append(*undo, func() {
		rules.CompareAndDelete(id, rule)
		if ids != nil {
			ids.FreeID(int64(id))
		}
	})
	return nil
}

func reserveRecoveryRules(upf *UPF, pdrs map[uint16]*PDR, urrs map[uint32]*UrrEntry, undo *[]func()) error {
	fars, bars, qers := make(map[uint32]*FAR), make(map[uint8]*BAR), make(map[uint32]*QER)
	for id, pdr := range pdrs {
		if pdr == nil || pdr.PDRID != id || pdr.FAR == nil || pdr.FAR.PeerUPF != nil {
			return fmt.Errorf("invalid persisted PDR %d", id)
		}
		if err := reserveRecoveryRule("PDR", id, pdr, upf.pdrIDGenerator, &upf.pdrPool, undo); err != nil {
			return err
		}
		far := pdr.FAR
		if existing := fars[far.FARID]; existing != nil {
			pdr.FAR = existing
		} else {
			if err := reserveRecoveryRule("FAR", far.FARID, far, upf.farIDGenerator, &upf.farPool, undo); err != nil {
				return err
			}
			fars[far.FARID] = far
			if bar := far.BAR; bar != nil {
				if existing := bars[bar.BARID]; existing != nil {
					far.BAR = existing
				} else {
					if err := reserveRecoveryRule("BAR", bar.BARID, bar, upf.barIDGenerator, &upf.barPool, undo); err != nil {
						return err
					}
					bars[bar.BARID] = bar
				}
			}
		}
		for i, qer := range pdr.QER {
			if qer == nil {
				return fmt.Errorf("invalid QER on PDR %d", id)
			}
			if existing := qers[qer.QERID]; existing != nil {
				pdr.QER[i] = existing
			} else {
				if err := reserveRecoveryRule("QER", qer.QERID, qer, upf.qerIDGenerator, &upf.qerPool, undo); err != nil {
					return err
				}
				qers[qer.QERID] = qer
			}
		}
		for i, urr := range pdr.URR {
			if urr == nil || urrs[urr.URRID] == nil || urrs[urr.URRID].Rule == nil {
				return fmt.Errorf("missing URR on PDR %d", id)
			}
			pdr.URR[i] = urrs[urr.URRID].Rule
		}
	}
	// URRs assigned by SMF are scoped to the PFCP session and tracked in UrrTable.
	return nil
}
