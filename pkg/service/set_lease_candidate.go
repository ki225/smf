package service

import (
	"context"
	"time"

	coordapi "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
	watchtools "k8s.io/client-go/tools/watch"

	"github.com/free5gc/smf/internal/logger"
)

// Reserve ownership before entering the stock client-go renewal loop. Only
// the elector's subsequent confirmation opens the local I/O and VIP gates.
func (l *activeSetLease) acquireCandidate(ctx context.Context) bool {
	api := l.Client.Leases(l.LeaseMeta.Namespace)
	name := l.LeaseMeta.Name
	var version string
	var expiry time.Time
	var stream *watchtools.RetryWatcher
	var events <-chan watch.Event
	defer func() {
		if stream != nil {
			stream.Stop()
			<-stream.Done()
		}
	}()
	for ctx.Err() == nil {
		delay := wait.Jitter(l.timers.RetryPeriod, 0.2)
		lease, err := api.Get(ctx, name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			version = ""
			lease = &coordapi.Lease{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: l.LeaseMeta.Namespace}}
			lease.Spec = l.candidateSpec(0)
			if _, err = api.Create(ctx, lease, metav1.CreateOptions{}); err == nil {
				return true
			}
		case err == nil:
			record := resourcelock.LeaseSpecToLeaderElectionRecord(&lease.Spec)
			if version != lease.ResourceVersion {
				version = lease.ResourceVersion
				expiry = time.Now().Add(time.Duration(record.LeaseDurationSeconds) * time.Second)
			}
			remaining := time.Until(expiry)
			switch {
			case record.HolderIdentity == l.Identity():
				// A previous successful write may have lost its response.
				return true
			case record.HolderIdentity == "" || remaining <= 0:
				lease.Spec = l.candidateSpec(record.LeaderTransitions + 1)
				if _, err = api.Update(ctx, lease, metav1.UpdateOptions{}); err == nil {
					return true
				}
			default:
				delay = min(delay, remaining)
				if stream == nil {
					stream, err = watchtools.NewRetryWatcherWithContext(ctx, version, &cache.ListWatch{
						WatchFuncWithContext: func(ctx context.Context, opts metav1.ListOptions) (watch.Interface, error) {
							opts.FieldSelector = fields.OneTermEqualSelector("metadata.name", name).String()
							return l.watchClient.Watch(ctx, opts)
						},
					})
					if err == nil {
						events = stream.ResultChan()
					}
				}
			}
		}
		if err != nil && ctx.Err() == nil && !apierrors.IsConflict(err) && !apierrors.IsAlreadyExists(err) {
			logger.MainLog.Warnf("SMF Set Lease %s acquisition: %v", name, err)
		}
		timer := time.NewTimer(delay)
	waitForRetry:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-timer.C:
				break waitForRetry
			case event, open := <-events:
				if !open {
					events, stream = nil, nil
					continue // Keep the retry delay on a forbidden or failed watch.
				}
				if event.Type == watch.Modified || event.Type == watch.Added {
					obj, ok := event.Object.(*coordapi.Lease)
					if ok && obj.Name == name && (obj.Spec.HolderIdentity == nil || *obj.Spec.HolderIdentity == "") {
						break waitForRetry // Always GET again before attempting CAS.
					}
				}
			}
		}
		timer.Stop()
	}
	return false
}

func (l *activeSetLease) candidateSpec(transitions int) coordapi.LeaseSpec {
	now := metav1.Now()
	return resourcelock.LeaderElectionRecordToLeaseSpec(&resourcelock.LeaderElectionRecord{
		HolderIdentity: l.Identity(), LeaseDurationSeconds: int(l.timers.LeaseDuration / time.Second),
		AcquireTime: now, RenewTime: now, LeaderTransitions: transitions,
	})
}
