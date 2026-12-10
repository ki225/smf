package processor

import (
	"encoding/binary"

	"github.com/wmnsk/go-pfcp/ie"

	smf_context "github.com/free5gc/smf/internal/context"
)

// TS 29.244 5.9: vendor-specific IEs can carry extensions such as the local
// ownership generation. An Association Setup Response with generation zero
// advertises version 1 of this extension.
const takeoverGenerationIE = 0x8001

// Fence every session write only when SMF Set takeover is enabled and the
// context has a persisted ownership generation. Legacy sessions remain unfenced.
func (p *Processor) sessionGenerationIEs(sm *smf_context.SMContext) []*ie.IE {
	if p.takeoverSet == "" || p.takeoverEnterpriseID == 0 || sm.OwnershipGeneration == 0 {
		return nil
	}
	return []*ie.IE{newTakeoverGenerationIE(p.takeoverEnterpriseID, sm.OwnershipGeneration)}
}

func newTakeoverGenerationIE(enterprise uint16, generation int64) *ie.IE {
	payload := make([]byte, 9)
	payload[0] = 1
	binary.BigEndian.PutUint64(payload[1:], uint64(generation))
	return ie.NewVendorSpecificIE(takeoverGenerationIE, enterprise, payload)
}

func hasTakeoverGeneration(fields []*ie.IE, enterprise uint16, generation int64) bool {
	found := false
	for _, field := range fields {
		if field.Type != takeoverGenerationIE || field.EnterpriseID != enterprise {
			continue
		}
		if found || len(field.Payload) != 9 || field.Payload[0] != 1 ||
			binary.BigEndian.Uint64(field.Payload[1:]) != uint64(generation) {
			return false
		}
		found = true
	}
	return found
}
