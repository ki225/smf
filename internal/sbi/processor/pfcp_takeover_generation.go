package processor

import (
	"encoding/binary"

	"github.com/wmnsk/go-pfcp/ie"
)

// Private PFCP IE shared with the paired UPF. Generation zero in an
// Association Setup Response advertises version 1 of the extension.
const takeoverGenerationIE = 0x8001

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
