package processor

import (
	"sync"
	"time"

	"github.com/free5gc/smf/internal/sbi/consumer"
	"github.com/free5gc/smf/pkg/app"
)

const (
	CONTEXT_NOT_FOUND = "CONTEXT_NOT_FOUND"
)

type ProcessorSmf interface {
	app.App

	Consumer() *consumer.Consumer
}

type Processor struct {
	ProcessorSmf
	smContextStore         smContextStore
	sessionOwnerID         string
	takeoverSet            string
	takeoverEnterpriseID   uint16
	takeoverLocks          [64]sync.Mutex
	pendingTakeovers       sync.Map // map[SMContext.Ref]*pendingSMContextTakeover
	pendingTakeoverReports sync.Map // local SEID -> takeoverReportPeer

	// Pending work is in memory in this stage; each entry is guarded by SMLock.
	chargingWork     sync.Map // map[SMContext.Ref]*chargingWork
	chargingReleases sync.Map // map[SMContext.Ref]*chargingReleaseContinuation
	snapshotRetries  sync.Map // map[*SMContext]time.Time
	retryInFlight    sync.Map // map[*SMContext]struct{}: sessions with a running retry worker
	retryInit        sync.Once
	retrySlotCh      chan struct{}
	retryKickCh      chan struct{}
	// retryBudget overrides factory Charging.RetryBudget when non-zero (tests).
	retryBudget      time.Duration
	activePFCPMu     sync.RWMutex
	activePFCPClient ActivePFCPClient
}

func NewProcessor(smf ProcessorSmf) (*Processor, error) {
	p := &Processor{
		ProcessorSmf: smf,
	}
	return p, nil
}
