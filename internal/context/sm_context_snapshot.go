package context

import (
	"net"

	"github.com/free5gc/openapi/models"
	"github.com/free5gc/smf/internal/pfcp/pfcptype"
)

// SMContextSnapshot contains session data that can be read by another SMF.
// Loading this data does not register a live context or allocate local resources.
type SMContextSnapshot struct {
	Ref               string
	SUPI              string
	PDUSessionID      int32
	DNN               string
	SNSSAI            *models.Snssai
	UEIP              net.IP
	UseStaticIP       bool
	SessionType       uint8
	State             SMContextState
	UpCnxState        models.Smf_PDUSess_UpCnxState
	SMStatusNotifyURI string
	SMPolicyID        string
	ChargingDataRef   string
	SelectedUPF       string
	ANIP              net.IP
	ANTEID            uint32
	NRDCIndicator     bool
	SecondaryANIP     net.IP
	SecondaryANTEID   uint32
	LocalULTEID       uint32
	LocalDLTEID       uint32
	LocalSplitULTEID  uint32
	LocalSplitDLTEID  uint32
	PFCPSessions      map[string]PFCPSessionSnapshot
	Recovery          *SMContextRecoverySnapshot `json:",omitempty"`
}

type PFCPSessionSnapshot struct {
	NodeID           pfcptype.NodeID
	LocalSEID        uint64
	RemoteSEID       uint64
	CPAddress        net.IP `json:",omitempty"`
	PreviousCPFSEID  *FSEID `json:",omitempty"`
	ChosenFTEIDs     map[uint8]*pfcptype.FTEID
	TrafficEndpoints map[uint8]bool
	Rules            map[uint16]PFCPRuleSnapshot
}

type PFCPRuleSnapshot struct {
	FARID  uint32
	BARID  uint8
	QERIDs []uint32
	URRIDs []uint32
}

// Snapshot is serialized by the caller while holding SMLock.
func (sm *SMContext) Snapshot() SMContextSnapshot {
	record := SMContextSnapshot{
		Ref: sm.Ref, SUPI: sm.Identifier, PDUSessionID: sm.PDUSessionID,
		UEIP: sm.PDUAddress, UseStaticIP: sm.UseStaticIP, SessionType: sm.SelectedPDUSessionType,
		State: sm.State(), UpCnxState: sm.UpCnxState, SMStatusNotifyURI: sm.SmStatusNotifyUri,
		SMPolicyID: sm.SMPolicyID, ChargingDataRef: sm.ChargingDataRef,
		LocalULTEID: sm.LocalULTeid, LocalDLTEID: sm.LocalDLTeid,
		NRDCIndicator:    sm.NrdcIndicator,
		LocalSplitULTEID: sm.LocalULTeidForSplitPDUSession, LocalSplitDLTEID: sm.LocalDLTeidForSplitPDUSession,
		PFCPSessions: make(map[string]PFCPSessionSnapshot, len(sm.PFCPContext)),
	}
	if sm.Smf_PDUSess_SmContextCreateData != nil {
		record.DNN, record.SNSSAI = sm.Dnn, sm.SNssai
	}
	if sm.SelectedUPF != nil {
		record.SelectedUPF = sm.SelectedUPF.Name
	}
	if sm.Tunnel != nil {
		record.ANIP, record.ANTEID = sm.Tunnel.ANInformation.IPAddress, sm.Tunnel.ANInformation.TEID
	}
	if sm.DCTunnel != nil {
		record.SecondaryANIP = sm.DCTunnel.ANInformation.IPAddress
		record.SecondaryANTEID = sm.DCTunnel.ANInformation.TEID
	}
	for key, session := range sm.PFCPContext {
		entry := PFCPSessionSnapshot{
			NodeID: session.NodeID, LocalSEID: session.LocalSEID, RemoteSEID: session.RemoteSEID,
			ChosenFTEIDs: session.chosenFTEIDs, TrafficEndpoints: session.trafficEndpoints,
			Rules: make(map[uint16]PFCPRuleSnapshot, len(session.PDRs)),
		}
		for id, pdr := range session.PDRs {
			rule := PFCPRuleSnapshot{}
			if pdr.FAR != nil {
				rule.FARID = pdr.FAR.FARID
				if pdr.FAR.BAR != nil {
					rule.BARID = pdr.FAR.BAR.BARID
				}
			}
			for _, qer := range pdr.QER {
				rule.QERIDs = append(rule.QERIDs, qer.QERID)
			}
			for _, urr := range pdr.URR {
				rule.URRIDs = append(rule.URRIDs, urr.URRID)
			}
			entry.Rules[id] = rule
		}
		record.PFCPSessions[key] = entry
	}
	return record
}

// SnapshotForRecovery includes the live single-UPF datapath when it can be
// restored. The caller serializes it while holding SMLock.
func (sm *SMContext) SnapshotForRecovery() SMContextSnapshot {
	record := sm.Snapshot()
	record.Recovery = sm.recoverySnapshot()
	// Keep report identities during procedures that temporarily make the
	// context ineligible for takeover. An existing session is still known.
	address := GetSelf().ExternalIP()
	for key, entry := range record.PFCPSessions {
		entry.CPAddress = address
		entry.PreviousCPFSEID = sm.PFCPContext[key].PreviousCPFSEID
		record.PFCPSessions[key] = entry
	}
	return record
}
