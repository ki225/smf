package service

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	coordapi "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordination "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection"
	"k8s.io/client-go/tools/leaderelection/resourcelock"

	"github.com/free5gc/smf/pkg/factory"
)

type leaseTestTransport func(*http.Request) (*http.Response, error)

func (f leaseTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Run kubectl proxy for the test cluster, then set SMF_LEASE_TEST_API to its
// URL and SMF_LEASE_TEST_NAMESPACE to a disposable namespace.
func TestLiveLeaseAcquisition(t *testing.T) {
	host, ns := os.Getenv("SMF_LEASE_TEST_API"), os.Getenv("SMF_LEASE_TEST_NAMESPACE")
	if host == "" || ns == "" {
		t.Skip("requires an explicit lab API URL and namespace")
	}
	config := &rest.Config{Host: host}
	client, err := coordination.NewForConfig(config)
	require.NoError(t, err)
	api := client.Leases(ns)
	profiles := []factory.ActiveSetTimers{
		{LeaseDuration: 5 * time.Second, RenewDeadline: 3 * time.Second, RetryPeriod: 500 * time.Millisecond},
		{LeaseDuration: 2 * time.Second, RenewDeadline: 1500 * time.Millisecond, RetryPeriod: 300 * time.Millisecond},
		{LeaseDuration: time.Second, RenewDeadline: 700 * time.Millisecond, RetryPeriod: 150 * time.Millisecond},
	}
	for _, timers := range profiles {
		for i := 0; i < 10; i++ {
			modes := []string{"watch-expiry"}
			if timers == profiles[0] {
				modes = []string{"poll-release", "watch-release"}
				if i%2 == 1 {
					modes[0], modes[1] = modes[1], modes[0]
				}
			}
			for _, mode := range modes {
				t.Run(fmt.Sprintf("%s/%s/%02d", timers.LeaseDuration, mode, i+1), func(t *testing.T) {
					old := "previous-owner"
					seconds := int32(timers.LeaseDuration / time.Second)
					obj, err := api.Create(t.Context(), &coordapi.Lease{
						ObjectMeta: metav1.ObjectMeta{GenerateName: "smf-election-trial-"},
						Spec:       coordapi.LeaseSpec{HolderIdentity: &old, LeaseDurationSeconds: &seconds},
					}, metav1.CreateOptions{})
					require.NoError(t, err)
					defer func() {
						cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
						defer cancel()
						require.NoError(t, api.Delete(cleanup, obj.Name, metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &obj.UID}}))
					}()
					ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
					defer cancel()
					read := make(chan time.Time, 1)
					cfg := rest.CopyConfig(config)
					cfg.Timeout = leaseRequestTimeout(timers)
					cfg.Wrap(func(rt http.RoundTripper) http.RoundTripper {
						return leaseTestTransport(func(req *http.Request) (*http.Response, error) {
							resp, err := rt.RoundTrip(req)
							if req.Method == "GET" && err == nil && resp.StatusCode == 200 {
								select {
								case read <- time.Now():
								default:
								}
							}
							return resp, err
						})
					})
					candidate, err := coordination.NewForConfig(cfg)
					require.NoError(t, err)
					l := &activeSetLease{LeaseLock: &resourcelock.LeaseLock{Client: candidate,
						LeaseMeta: metav1.ObjectMeta{Name: obj.Name, Namespace: ns}, LockConfig: resourcelock.ResourceLockConfig{Identity: "backup"}},
						watchClient: api, timers: timers}
					ready := make(chan time.Time, 1)
					active := func(ctx context.Context) { ready <- time.Now(); <-ctx.Done() }
					done := make(chan struct{})
					if mode == "poll-release" {
						e, err := leaderelection.NewLeaderElector(leaderelection.LeaderElectionConfig{Lock: l,
							LeaseDuration: timers.LeaseDuration, RenewDeadline: timers.RenewDeadline, RetryPeriod: timers.RetryPeriod,
							Callbacks: leaderelection.LeaderCallbacks{OnStartedLeading: active, OnStoppedLeading: func() {}}})
						require.NoError(t, err)
						go func() { defer close(done); e.Run(ctx) }()
					} else {
						go func() {
							defer close(done)
							if err := l.run(ctx, active); err != nil {
								t.Errorf("elect: %v", err)
							}
						}()
					}
					defer func() { cancel(); <-done }()
					var start time.Time
					select {
					case start = <-read:
					case <-ctx.Done():
						t.Fatal("standby did not read Lease")
					}
					if mode != "watch-expiry" {
						time.Sleep(timers.RetryPeriod * time.Duration(1+2*i) / 20)
						obj.Spec.HolderIdentity = nil
						start = time.Now()
						_, err = api.Update(ctx, obj, metav1.UpdateOptions{})
						require.NoError(t, err)
					}
					select {
					case end := <-ready:
						elapsed := end.Sub(start)
						if mode == "watch-expiry" {
							require.GreaterOrEqual(t, elapsed, timers.LeaseDuration)
						}
						t.Logf("sample mode=%s lease=%s elapsed_ms=%.1f", mode, timers.LeaseDuration, float64(elapsed)/float64(time.Millisecond))
					case <-ctx.Done():
						t.Fatal("standby failed to acquire Lease")
					}
				})
			}
		}
	}
}
