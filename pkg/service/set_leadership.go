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
)

const (
	setLeaseDuration = 15 * time.Second
	setRenewDeadline = 10 * time.Second
	setRetryPeriod   = 2 * time.Second
)

type activeSetLease struct {
	resourcelock.Interface
	validUntil atomic.Pointer[time.Time]
}

func newActiveSetLease(setID string) (*activeSetLease, error) {
	config, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("configure in-cluster SMF Set Lease: %w", err)
	}
	config.Timeout = setRetryPeriod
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
	return &activeSetLease{Interface: &resourcelock.LeaseLock{
		LeaseMeta:  metav1.ObjectMeta{Namespace: strings.TrimSpace(string(namespace)), Name: activeSetLeaseName(setID)},
		Client:     client,
		LockConfig: resourcelock.ResourceLockConfig{Identity: pod + "/" + uuid.NewString()},
	}}, nil
}

func activeSetLeaseName(setID string) string {
	hash := sha256.Sum256([]byte(strings.ToLower(setID)))
	return fmt.Sprintf("smf-set-%x", hash)
}

func (l *activeSetLease) Create(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	started := time.Now()
	err := l.Interface.Create(ctx, record)
	if err == nil {
		l.recordRenewal(started)
	}
	return err
}

func (l *activeSetLease) Update(ctx context.Context, record resourcelock.LeaderElectionRecord) error {
	started := time.Now()
	err := l.Interface.Update(ctx, record)
	if err == nil {
		l.recordRenewal(started)
	}
	return err
}

func (l *activeSetLease) recordRenewal(started time.Time) {
	// Expire local I/O permission before another candidate can take the Lease,
	// even if this process resumes from a pause before the election loop runs.
	until := started.Add(setRenewDeadline)
	l.validUntil.Store(&until)
}

func (l *activeSetLease) run(ctx context.Context, runActive func(context.Context)) error {
	electionCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	acquired := make(chan context.Context, 1)
	done := make(chan struct{})
	elector, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{
		Lock: l, LeaseDuration: setLeaseDuration, RenewDeadline: setRenewDeadline, RetryPeriod: setRetryPeriod,
		Callbacks: leaderelection.LeaderCallbacks{
			OnStartedLeading: func(ctx context.Context) { acquired <- ctx },
			OnStoppedLeading: func() { l.validUntil.Store(nil) },
		},
	})
	if err != nil {
		return err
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
