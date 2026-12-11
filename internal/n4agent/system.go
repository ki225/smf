package n4agent

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	coordination "k8s.io/client-go/kubernetes/typed/coordination/v1"
)

// CommandVIP manages the VIP with the ip and arping commands.
type CommandVIP struct {
	Interface string
	Prefix    netip.Prefix
	// AnnounceCount is the number of gratuitous ARP packets.
	AnnounceCount int
	Log           Logger
}

func (v *CommandVIP) run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// Present reports whether the VIP is on the interface, with any prefix length.
func (v *CommandVIP) Present() (bool, error) {
	out, err := v.run("ip", "-4", "-o", "addr", "show", "dev", v.Interface)
	if err != nil {
		return false, err
	}
	return containsAddress(out, v.Prefix.Addr()), nil
}

func containsAddress(ipOutput string, addr netip.Addr) bool {
	for _, field := range strings.Fields(ipOutput) {
		if prefix, err := netip.ParsePrefix(field); err == nil && prefix.Addr() == addr {
			return true
		}
	}
	return false
}

// Install adds the VIP to the interface.
func (v *CommandVIP) Install() error {
	_, err := v.run("ip", "addr", "replace", v.Prefix.String(), "dev", v.Interface)
	return err
}

// Withdraw removes the VIP from the interface.
func (v *CommandVIP) Withdraw() error {
	present, err := v.Present()
	if err != nil || !present {
		return err
	}
	_, err = v.run("ip", "addr", "del", v.Prefix.String(), "dev", v.Interface)
	return err
}

// Announce sends unsolicited ARP so that the UPF updates its neighbour entry.
func (v *CommandVIP) Announce() {
	count := v.AnnounceCount
	if count <= 0 {
		count = 2
	}
	addr := v.Prefix.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(count+2)*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "arping", "-U", "-c", fmt.Sprint(count), "-I", v.Interface,
		"-s", addr, addr).CombinedOutput()
	if err != nil && v.Log != nil {
		v.Log.Warnf("Gratuitous ARP for %s: %v: %s", addr, err, strings.TrimSpace(string(out)))
	}
}

// KubernetesReleaser releases a coordination.k8s.io Lease.
type KubernetesReleaser struct {
	Client coordination.CoordinationV1Interface
}

// Release clears the holder the same way client-go's leader election does on
// release. The update carries the read resourceVersion, so it fails if the
// Lease changed hands in between.
func (r *KubernetesReleaser) Release(ctx context.Context, namespace, name, identity string) (bool, error) {
	leases := r.Client.Leases(namespace)
	lease, err := leases.Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != identity {
		return false, nil
	}
	now := metav1.NewMicroTime(time.Now())
	holder, duration := "", int32(1)
	lease.Spec.HolderIdentity = &holder
	lease.Spec.LeaseDurationSeconds = &duration
	lease.Spec.AcquireTime = &now
	lease.Spec.RenewTime = &now
	if _, err := leases.Update(ctx, lease, metav1.UpdateOptions{}); err != nil {
		if apierrors.IsConflict(err) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}
