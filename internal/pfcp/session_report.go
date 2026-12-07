package pfcp

import (
	"net"

	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

// SessionReportHandler owns the SMF procedure behind a PFCP Session Report.
// PfcpServer keeps wire/transaction concerns here while Processor performs
// SM-context, AMF and charging work without importing the PFCP server package.
type SessionReportHandler interface {
	HandleSessionReportRequest(*message.SessionReportRequest, *net.UDPAddr) (cause uint8, remoteSEID uint64)
}

type sessionReportHandlerWithIEs interface {
	HandleSessionReportRequestWithIEs(*message.SessionReportRequest, *net.UDPAddr) (cause uint8, remoteSEID uint64, ies []*ie.IE)
}

func (s *PfcpServer) SetSessionReportHandler(handler SessionReportHandler) {
	s.sessionReportMu.Lock()
	s.sessionReportHandler = handler
	s.sessionReportMu.Unlock()
}

func (s *PfcpServer) handleSessionReportRequest(
	request *message.SessionReportRequest,
	remote *net.UDPAddr,
) *message.SessionReportResponse {
	cause := ie.CauseServiceNotSupported
	remoteSEID := uint64(0)
	var responseIEs []*ie.IE

	s.sessionReportMu.RLock()
	handler := s.sessionReportHandler
	s.sessionReportMu.RUnlock()
	if handler == nil {
		s.log.Warn("reject PFCP Session Report Request: session report handler is not configured")
	} else if extended, ok := handler.(sessionReportHandlerWithIEs); ok {
		cause, remoteSEID, responseIEs = extended.HandleSessionReportRequestWithIEs(request, remote)
	} else {
		cause, remoteSEID = handler.HandleSessionReportRequest(request, remote)
	}

	ies := append([]*ie.IE{ie.NewCause(cause)}, responseIEs...)
	if cause == ie.CauseRequestAccepted && !s.associationConfig().UsesSSET() {
		for _, responseIE := range responseIEs {
			if responseIE != nil && responseIE.Type == ie.FSEID {
				if nodeID := s.localNodeIDIE(); nodeID != nil {
					ies = append(ies, nodeID)
				}
				break
			}
		}
	}
	return message.NewSessionReportResponse(0, 0, remoteSEID, request.Sequence(), 0, ies...)
}
