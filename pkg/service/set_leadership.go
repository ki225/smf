package service

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordination "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	smf_context "github.com/free5gc/smf/internal/context"
	"github.com/free5gc/smf/pkg/factory"
)

type activeSetLease struct {
	*resourcelock.LeaseLock
	watchClient coordination.LeaseInterface
	timers      factory.ActiveSetTimers
	validUntil  atomic.Pointer[time.Time]
	// onTerm, if set before run, receives the end of every Lease term, and the
	// zero time when leadership ends.
	onTerm func(time.Time)
}

func newActiveSetLease(pfcp *factory.PFCP) (*activeSetLease, error) {
	config, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("configure in-cluster SMF Set Lease: %w", err)
	}
	timers := pfcp.SetLeaseTimers()
	watchClient, err := coordination.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create SMF Set watch client: %w", err)
	}
	config.Timeout = leaseRequestTimeout(timers)
	client, err := coordination.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("create SMF Set Lease client: %w", err)
	}
	namespace, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
	if err != nil {
		return nil, fmt.Errorf("read SMF Set Lease namespace: %w", err)
	}
	pod, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("identify SMF Set participant: %w", err)
	}
	ns := strings.TrimSpace(string(namespace))
	return &activeSetLease{timers: timers, watchClient: watchClient.Leases(ns), LeaseLock: &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Namespace: ns, Name: activeSetLeaseName(pfcp.SMFSetID)},
		Client:     client,
		LockConfig: resourcelock.ResourceLockConfig{Identity: pod + "/" + uuid.NewString()},
	}}, nil
}

// leaseRequestTimeout bounds one Lease API request. It was RetryPeriod (500 ms
// with the 5s/3s/500ms timers), which is shorter than the API server and etcd
// latency spikes seen on a busy host, so renewals timed out and the SMF
// fenced itself with a healthy API server. Half of RenewDeadline still leaves
// room for a second attempt and stays strictly below RenewDeadline, so the
// self-fencing instant (the end of the renew deadline without a successful
// renewal) does not move; only a request that is merely slow is no longer
// counted as failed. Validation guarantees RenewDeadline > 1.2*RetryPeriod.
func leaseRequestTimeout(timers factory.ActiveSetTimers) time.Duration {
	return timers.RenewDeadline / 2
}

func activeSetLeaseName(setID string) string {
	hash := sha256.Sum256([]byte(strings.ToLower(setID)))
	return fmt.Sprintf("smf-set-%x", hash)
}

func (l *activeSetLease) Create(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	started := time.Now()
	err := l.LeaseLock.Create(ctx, record)
	if err == nil {
		l.recordRenewal(started)
	}
	return err
}

func (l *activeSetLease) Update(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	started := time.Now()
	err := l.LeaseLock.Update(ctx, record)
	if err == nil {
		l.recordRenewal(started)
	}
	return err
}

func (l *activeSetLease) recordRenewal(started time.Time) {
	// Expire local I/O permission before another candidate can take the Lease,
	// even if this process resumes from a pause before the election loop runs.
	until := started.Add(l.timers.RenewDeadline)
	l.validUntil.Store(&until)
	if l.onTerm != nil {
		l.onTerm(until)
	}
}

// identity returns this participant's Lease holder identity.
func (l *activeSetLease) identity() string {
	return l.Identity()
}

// leaseMeta returns the Lease namespace and name.
func (l *activeSetLease) leaseMeta() (string, string) {
	return l.LeaseMeta.Namespace, l.LeaseMeta.Name
}

func (l *activeSetLease) run(ctx context.Context, runActive func(context.Context)) error {
	electionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	acquired := make(chan context.Context, 1)
	done := make(chan struct{})
	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock: l, LeaseDuration: l.timers.LeaseDuration, RenewDeadline: l.timers.RenewDeadline, RetryPeriod: l.timers.RetryPeriod,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(ctx context.Context) { acquired <- ctx },
			OnStoppedLeading: func() {
				l.validUntil.Store(nil)
				if l.onTerm != nil {
					l.onTerm(time.Time{})
				}
			},
		},
	})
	if err != nil {
		return err
	}
	if !l.acquireCandidate(electionCtx) {
		return nil
	}
	go func() {
		defer close(done)
		elector.Run(electionCtx)
	}()
	select {
	case activeCtx := <-acquired:
		if activeCtx.Err() == nil && ctx.Err() == nil {
			runActive(activeCtx)
		}
	case <-ctx.Done():
	case <-done:
	}
	cancel()
	<-done
	return nil
}

func (a *SmfApp) SMFSetActive() bool {
	if a.setLease == nil {
		return true
	}
	until := a.setLease.validUntil.Load()
	return until != nil && a.ctx.Err() == nil && time.Now().Before(*until)
}

func (a *SmfApp) SMFSetReady() bool {
	if a.setLease == nil {
		return true
	}
	if !a.SMFSetActive() {
		return false
	}
	upi := a.smfCtx.UserPlaneInformation
	upi.Mu.RLock()
	defer upi.Mu.RUnlock()
	for _, node := range upi.UPFs {
		if node.UPF.AssociationState() == smf_context.AssociationEstablished {
			return true
		}
	}
	return false
}

func (a *SmfApp) waitForSetAssociation() bool {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for !a.SMFSetReady() {
		select {
		case <-a.ctx.Done():
			return false
		case <-ticker.C:
		}
	}
	return true
}
