package service

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/free5gc/smf/pkg/factory"
	"github.com/stretchr/testify/require"
	coordapi "k8s.io/api/coordination/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordination "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/leaderelection/resourcelock"
)

func TestSetLeadershipChangesHandsWithoutConcurrentActivePods(t *testing.T) {
	api := newLeaseTestServer(t)
	client, err := coordination.NewForConfig(&rest.Config{
		Host: api.URL, Timeout: time.Second,
		ContentConfig: rest.ContentConfig{ContentType: "application/json", AcceptContentTypes: "application/json"},
	})
	require.NoError(t, err)

	const setID = "setha.smfset.example.org"
	timers := factory.ActiveSetTimers{LeaseDuration: 2 * time.Second, RenewDeadline: time.Second, RetryPeriod: 100 * time.Millisecond}
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	started := make(chan string, 2)
	stopped := make(chan error, 2)
	participants := make(map[string]*SmfApp)
	start := func(pod string) {
		podCtx, stop := context.WithCancel(ctx)
		lease := &activeSetLease{timers: timers, Interface: &resourcelock.LeaseLock{
			LeaseMeta: metav1.ObjectMeta{Namespace: "free5gc", Name: activeSetLeaseName(setID)},
			Client:    client, LockConfig: resourcelock.ResourceLockConfig{Identity: pod},
		}}
		participants[pod] = &SmfApp{ctx: podCtx, cancel: stop, setLease: lease}
		go func() {
			stopped <- lease.run(podCtx, func(activeCtx context.Context) {
				started <- pod
				<-activeCtx.Done()
			})
		}()
	}
	start("smf-a")
	start("smf-b")

	nextActive := func() string {
		t.Helper()
		select {
		case pod := <-started:
			return pod
		case <-ctx.Done():
			t.Fatal("no Active SMF before deadline")
			return ""
		}
	}
	winner := nextActive()
	for pod, smf := range participants {
		require.Equal(t, pod == winner, smf.SMFSetActive())
	}
	select {
	case pod := <-started:
		t.Fatalf("%s became Active while %s still held the Lease", pod, winner)
	case <-time.After(timers.RetryPeriod):
	}

	participants[winner].cancel()
	require.NoError(t, <-stopped)
	require.False(t, participants[winner].SMFSetActive())
	successor := nextActive()
	require.NotEqual(t, winner, successor)
	require.True(t, participants[successor].SMFSetActive())
	restarted := winner + "-restarted"
	start(restarted)
	select {
	case pod := <-started:
		t.Fatalf("%s became Active while %s still held the Lease", pod, successor)
	case <-time.After(timers.RetryPeriod):
	}
	require.False(t, participants[restarted].SMFSetActive())
	require.True(t, participants[successor].SMFSetActive())
	participants[restarted].cancel()
	require.NoError(t, <-stopped)
	participants[successor].cancel()
	require.NoError(t, <-stopped)
}

func TestSetLeadershipExpiresLocallyWithoutRenewal(t *testing.T) {
	lease := &activeSetLease{timers: (&factory.PFCP{}).SetLeaseTimers()}
	smf := &SmfApp{ctx: t.Context(), setLease: lease}
	require.False(t, smf.SMFSetActive())
	lease.recordRenewal(time.Now())
	require.True(t, smf.SMFSetActive())
	lease.recordRenewal(time.Now().Add(-lease.timers.RenewDeadline))
	require.False(t, smf.SMFSetActive())
}

func newLeaseTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	var lease *coordapi.Lease
	var version int
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		reject := func(code int, reason metav1.StatusReason) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(metav1.Status{
				TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"},
				Status:   metav1.StatusFailure, Code: int32(code), Reason: reason,
			})
		}
		switch r.Method {
		case http.MethodGet:
			if lease == nil {
				reject(http.StatusNotFound, metav1.StatusReasonNotFound)
				return
			}
		case http.MethodPost, http.MethodPut:
			var next coordapi.Lease
			if err := json.NewDecoder(r.Body).Decode(&next); err != nil {
				reject(http.StatusBadRequest, metav1.StatusReasonBadRequest)
				return
			}
			if r.Method == http.MethodPost && lease != nil {
				reject(http.StatusConflict, metav1.StatusReasonAlreadyExists)
				return
			}
			if r.Method == http.MethodPut && (lease == nil || next.ResourceVersion != lease.ResourceVersion) {
				reject(http.StatusConflict, metav1.StatusReasonConflict)
				return
			}
			version++
			next.ResourceVersion = strconv.Itoa(version)
			lease = &next
		default:
			reject(http.StatusMethodNotAllowed, metav1.StatusReasonMethodNotAllowed)
			return
		}
		_ = json.NewEncoder(w).Encode(lease)
	}))
	t.Cleanup(api.Close)
	return api
}

func TestLeaseRequestTimeoutIsHalfRenewDeadline(t *testing.T) {
	for _, timers := range []factory.ActiveSetTimers{
		{LeaseDuration: 5 * time.Second, RenewDeadline: 3 * time.Second, RetryPeriod: 500 * time.Millisecond},
		{LeaseDuration: 2 * time.Second, RenewDeadline: 1500 * time.Millisecond, RetryPeriod: 300 * time.Millisecond},
		{LeaseDuration: 15 * time.Second, RenewDeadline: 10 * time.Second, RetryPeriod: 2 * time.Second},
	} {
		got := leaseRequestTimeout(timers)
		require.Equal(t, timers.RenewDeadline/2, got)
		require.Less(t, got, timers.RenewDeadline, "a request must not outlive the renew deadline")
		require.Greater(t, got, timers.RetryPeriod, "a request may take longer than one retry period")
	}
}
