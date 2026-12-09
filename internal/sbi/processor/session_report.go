package processor

import (
	"errors"
	"fmt"
	"net"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"

	"github.com/free5gc/openapi/mediatype/multipart"
	"github.com/free5gc/openapi/models"
	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/smf/internal/logger"
)

// HandleSessionReportRequest executes the SMF procedure for one already parsed
// go-pfcp Session Report Request. It runs in the bounded PFCP worker pool, so a
// report burst cannot create one unbounded goroutine per Usage Report.
func (p *Processor) HandleSessionReportRequest(
	request *message.SessionReportRequest,
	remote *net.UDPAddr,
) (cause uint8, remoteSEID uint64) {
	cause, remoteSEID, _ = p.HandleSessionReportRequestWithIEs(request, remote)
	return cause, remoteSEID
}

// HandleSessionReportRequestWithIEs also returns the relocation IEs for a
// Session Report that was sent to an alternate SMF.
func (p *Processor) HandleSessionReportRequestWithIEs(
	request *message.SessionReportRequest, remote *net.UDPAddr,
) (uint8, uint64, []*ie.IE) {
	if request != nil && request.SEID() == 0 && p.takeoverSet != "" {
		return p.handleReroutedSessionReport(request, remote)
	}
	return p.handleLocalSessionReport(request, remote)
}

func (p *Processor) handleLocalSessionReport(
	request *message.SessionReportRequest, remote *net.UDPAddr,
) (uint8, uint64, []*ie.IE) {
	if request == nil {
		return ie.CauseMandatoryIEMissing, 0, []*ie.IE{ie.NewOffendingIE(ie.ReportType)}
	}

	localSEID := request.SEID()
	smContext := smf_context.GetSMContextBySEID(localSEID)
	if smContext == nil {
		if value, pending := p.pendingTakeoverReports.Load(localSEID); pending {
			peer := value.(takeoverReportPeer)
			if remote != nil && peer.IP.Equal(remote.IP) {
				// The UPF may already have applied the transfer before its response
				// arrives. A context-not-found response could remove that session.
				return ie.CauseSystemFailure, peer.RemoteSEID, nil
			}
		}
		smContext = smf_context.GetSMContextBySEID(localSEID)
	}
	if smContext == nil {
		if p.usesSharedN4VIP() {
			return p.handleReportAtSharedVIP(request, remote)
		}
		// TS 29.244 5.8.3: a report from a UPF without an established PFCP
		// association is rejected with "No established PFCP Association".
		// Another source keeps "Session context not found": it may be an
		// associated UPF's F-SEID address (TS 29.244 5.8.1).
		if remote != nil && smf_context.IsUnassociatedPFCPSource(remote.IP) {
			logger.PfcpLog.Warnf("reject PFCP Session Report Request from %v for SEID[%d]: no established PFCP association",
				remote, localSEID)
			return ie.CauseNoEstablishedPFCPAssociation, 0, nil
		}
		// TS 29.244 7.2.2.4.2: an unknown session gets a zero header SEID
		// with the Session context not found cause.
		logger.PfcpLog.Errorf("PFCP Session SEID[%d] not found", localSEID)
		return ie.CauseSessionContextNotFound, 0, nil
	}

	smContext.SMLock.Lock()
	defer smContext.SMLock.Unlock()
	return p.processSessionReportLocked(smContext, request, localSEID, remote)
}

func (p *Processor) processSessionReportLocked(
	smContext *smf_context.SMContext, request *message.SessionReportRequest, localSEID uint64, remote *net.UDPAddr,
) (uint8, uint64, []*ie.IE) {
	upfNodeID := smContext.GetNodeIDByLocalSEID(localSEID)
	upfAddress := upfNodeID.ResolveNodeIdToIp()
	if upfAddress.IsUnspecified() {
		logger.PfcpLog.Errorf("no PFCP session found with local SEID %d", localSEID)
		return ie.CauseNoEstablishedPFCPAssociation, 0, nil
	}

	pfcpContext := smContext.PFCPContext[upfAddress.String()]
	if pfcpContext == nil {
		logger.PfcpLog.Errorf("PFCP context for Node ID %s and local SEID %d not found", upfNodeID.String(), localSEID)
		return ie.CauseNoEstablishedPFCPAssociation, 0, nil
	}
	remoteSEID := pfcpContext.RemoteSEID
	if err := p.beginSessionOperation(smContext); err != nil {
		if errors.Is(err, ErrSMContextOwnershipLost) {
			if p.takeoverSet != "" && remote != nil && upfAddress.Equal(remote.IP) && remoteSEID != 0 {
				return ie.CauseRequestRejected, remoteSEID, nil
			}
			return ie.CauseSessionContextNotFound, 0, nil
		}
		smContext.Log.Warnf("Reserve PFCP report operation: %v", err)
		return ie.CauseSystemFailure, remoteSEID, nil
	}
	defer p.endSessionOperation(smContext)

	if cause, ies := validateSessionReportIEs(request); cause != ie.CauseRequestAccepted {
		return cause, remoteSEID, ies
	}
	var upf *smf_context.UPF
	if selected := smContext.SelectedUPF; selected != nil && selected.UPF != nil &&
		upfAddress.Equal(selected.UPF.NodeID.ResolveNodeIdToIp()) {
		upf = selected.UPF
	} else {
		upf = smf_context.RetrieveUPFNodeByNodeID(upfNodeID)
	}
	if upf == nil {
		logger.PfcpLog.Errorf("UPF[%s] not found", upfAddress)
		return ie.CauseNoEstablishedPFCPAssociation, remoteSEID, nil
	}
	if err := upf.IsAssociated(); err != nil {
		logger.PfcpLog.Warnf("PFCP Session Report Request rejected: %v", err)
		return ie.CauseNoEstablishedPFCPAssociation, remoteSEID, nil
	}

	if request.ReportType.HasDLDR() && smContext.UpCnxState == models.Smf_PDUSess_UpCnxState_DEACTIVATED {
		children, err := request.DownlinkDataReport.DownlinkDataReport()
		if err != nil {
			logger.PfcpLog.Errorf("decode PFCP Downlink Data Report: %v", err)
			return ie.CauseMandatoryIEIncorrect, remoteSEID, []*ie.IE{ie.NewOffendingIE(ie.DownlinkDataReport)}
		}
		for _, child := range children {
			if child != nil && child.Type == ie.DownlinkDataServiceInformation {
				logger.PfcpLog.Warn("PFCP Downlink Data Service Information handling is not implemented")
				break
			}
		}
		if err = p.notifyAMFOfDownlinkData(smContext); err != nil {
			logger.PfcpLog.Errorf("notify AMF for PFCP Downlink Data Report: %v", err)
			return ie.CauseSystemFailure, remoteSEID, nil
		}
	}

	if request.ReportType.HasUSAR() {
		if err := smContext.HandleReportsAtomically(request.UsageReport, upfNodeID, ""); err != nil {
			logger.PfcpLog.Errorf("decode PFCP Session Report Usage Report: %v", err)
			return ie.CauseMandatoryIEIncorrect, remoteSEID, []*ie.IE{ie.NewOffendingIE(ie.UsageReportWithinSessionReportRequest)}
		}
		p.ReportUsageAndUpdateQuota(smContext)
	}

	return ie.CauseRequestAccepted, remoteSEID, nil
}

func validateSessionReportIEs(request *message.SessionReportRequest) (uint8, []*ie.IE) {
	if request.ReportType == nil {
		return ie.CauseMandatoryIEMissing, []*ie.IE{ie.NewOffendingIE(ie.ReportType)}
	}
	if _, err := request.ReportType.ReportType(); err != nil {
		return ie.CauseMandatoryIEIncorrect, []*ie.IE{ie.NewOffendingIE(ie.ReportType)}
	}
	if request.ReportType.HasDLDR() && request.DownlinkDataReport == nil {
		return ie.CauseConditionalIEMissing, []*ie.IE{ie.NewOffendingIE(ie.DownlinkDataReport)}
	}
	if request.ReportType.HasUSAR() && len(request.UsageReport) == 0 {
		return ie.CauseConditionalIEMissing, []*ie.IE{ie.NewOffendingIE(ie.UsageReportWithinSessionReportRequest)}
	}
	return ie.CauseRequestAccepted, nil
}

func (p *Processor) notifyAMFOfDownlinkData(smContext *smf_context.SMContext) error {
	n2SM, err := smf_context.BuildPDUSessionResourceSetupRequestTransfer(smContext)
	if err != nil {
		return fmt.Errorf("build PDU Session Resource Setup Request Transfer: %w", err)
	}

	request := models.N1N2MessageTransferRequestBody{
		BinaryDataN2Information: &multipart.RelatedContent{
			ContentID: "N2SmInformation",
			Content:   n2SM,
		},
		JsonData: &models.Amf_Comm_N1N2MessageTransferReqData{
			PduSessionId: smContext.PDUSessionID,
			N1n2FailureTxfNotifURI: fmt.Sprintf("%s://%s:%d",
				smf_context.GetSelf().URIScheme,
				smf_context.GetSelf().RegisterIPv4,
				smf_context.GetSelf().SBIPort,
			),
			N2InfoContainer: &models.Amf_Comm_N2InfoContainer{
				N2InformationClass: models.Amf_Comm_N2InformationClass_SM,
				SmInfo: &models.Amf_Comm_N2SmInformation{
					PduSessionId: smContext.PDUSessionID,
					N2InfoContent: &models.Amf_Comm_N2InfoContent{
						NgapIeType: models.Amf_Comm_NgapIeType_PDU_RES_SETUP_REQ,
						NgapData:   &models.RefToBinaryData{ContentId: "N2SmInformation"},
					},
					SNssai: smContext.SNssai,
				},
			},
		},
	}

	ctx, _, err := smf_context.GetSelf().GetTokenCtxForNFInstance(
		models.Nrf_NFMgmt_ServiceName_NAMF_COMM,
		models.Nrf_NFMgmt_NFType_AMF,
		smContext.AMFProfile.NfInstanceId,
	)
	if err != nil {
		return fmt.Errorf("get NAMF_COMM token context: %w", err)
	}
	response, err := p.Consumer().N1N2MessageTransfer(
		ctx, smContext.Supi, request, smContext.CommunicationClientApiPrefix,
	)
	if err != nil {
		return fmt.Errorf("N1N2 Message Transfer: %w", err)
	}
	if response == nil {
		return fmt.Errorf("N1N2 Message Transfer returned no response")
	}

	switch response.Cause {
	case models.Amf_Comm_N1N2MessageTransferCause_ATTEMPTING_TO_REACH_UE:
		logger.PfcpLog.Infof("AMF is attempting to reach the UE")
	case models.Amf_Comm_N1N2MessageTransferCause_UE_NOT_RESPONDING:
		logger.PfcpLog.Warn("UE is not responding to AMF paging")
	}
	return nil
}
