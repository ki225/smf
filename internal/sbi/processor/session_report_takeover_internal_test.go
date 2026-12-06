package processor

import (
	"net"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	smf_context "github.com/free5gc/smf/internal/context"
)

func TestMongoReroutedReportUsesUPFAndCompleteCPFSEID(t *testing.T) {
	p := &Processor{takeoverSet: "test.smfset.example.org"}
	connectOwnershipTestStore(t, p)
	store := p.smContextStore.(*mongoSMContextStore)
	const upf, otherUPF = "192.0.2.2", "192.0.2.3"
	cpA, cpB := net.ParseIP("192.0.2.10"), net.ParseIP("192.0.2.11")
	add := func(ip net.IP, seid uint64) smf_context.SMContextSnapshot {
		id, operation := uuid.New(), uuid.NewString()
		ownership := smContextOwnership{ownerID: p.sessionOwnerID, generation: 1, operation: operation}
		_, err := store.collection.InsertOne(t.Context(), smContextDocument{
			Ref: id.String(), Version: smContextSchemaVersion, Payload: []byte("{}"), TakeoverSet: p.takeoverSet,
			OwnerID: ownership.ownerID, Generation: ownership.generation, Operation: ownership.operation,
		})
		require.NoError(t, err)
		t.Cleanup(func() { deleteMongoTestSMContext(t, p, id.String()) })
		snapshot := smf_context.SMContextSnapshot{Ref: id.URN(), PFCPSessions: map[string]smf_context.PFCPSessionSnapshot{
			upf: {LocalSEID: seid, RemoteSEID: 1, CPAddress: ip},
		}}
		require.NoError(t, store.save(t.Context(), snapshot, ownership))
		return snapshot
	}
	a, b := add(cpA, 10), add(cpB, 10)
	for _, tc := range []struct {
		ip   net.IP
		want string
	}{{cpA, a.Ref}, {cpB, b.Ref}} {
		doc, err := store.findReportContext(p.takeoverSet, []string{reportIdentityKey(upf, tc.ip, 10)})
		require.NoError(t, err)
		got, err := doc.snapshot(doc.Ref)
		require.NoError(t, err)
		require.Equal(t, tc.want, got.Ref)
	}
	for _, key := range []string{reportIdentityKey(otherUPF, cpA, 10), reportIdentityKey(upf, cpA, 11)} {
		_, err := store.findReportContext(p.takeoverSet, []string{key})
		require.ErrorIs(t, err, ErrSMContextNotFound)
	}
	duplicate := add(cpA, 10)
	require.NotEqual(t, a.Ref, duplicate.Ref)
	_, err := store.findReportContext(p.takeoverSet, []string{reportIdentityKey(upf, cpA, 10)})
	require.ErrorContains(t, err, "multiple SM contexts")
}
