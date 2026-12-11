// Command n4agent installs the shared N4 VIP for the SMF in the same pod.
//
// Run it in a sidecar container with NET_ADMIN and NET_RAW that shares a
// volume with the SMF container. See internal/n4agent for the protocol.
package main

import (
	"context"
	"errors"
	"flag"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	coordination "k8s.io/client-go/kubernetes/typed/coordination/v1"
	"k8s.io/client-go/rest"

	"github.com/free5gc/smf/internal/logger"
	"github.com/free5gc/smf/internal/n4agent"
	logger_util "github.com/free5gc/util/logger"
)

func main() {
	socket := flag.String("socket", "", "Unix socket in the volume shared with the SMF container")
	iface := flag.String("interface", "n4", "interface that carries the shared N4 VIP")
	address := flag.String("address", "", "shared N4 VIP with prefix length, for example 10.116.200.32/24")
	shutdownWait := flag.Duration("shutdown-wait", 10*time.Second,
		"how long to wait on SIGTERM for the SMF to disconnect, so its exit can release the Lease")
	flag.Parse()
	log := logger.NfLog.WithField(logger_util.FieldCategory, "N4Agent")

	prefix, err := netip.ParsePrefix(*address)
	if err != nil || !prefix.Addr().Is4() || !filepath.IsAbs(*socket) || *iface == "" {
		log.Fatalf("n4agent requires -socket (absolute path), -interface and an IPv4 -address with prefix length")
	}
	vip := &n4agent.CommandVIP{Interface: *iface, Prefix: prefix, Log: log}

	var releaser n4agent.LeaseReleaser
	if config, err := rest.InClusterConfig(); err != nil {
		log.Warnf("No Kubernetes API access, the Lease will expire instead of being released: %v", err)
	} else {
		config.Timeout = 2 * time.Second
		client, err := coordination.NewForConfig(config)
		if err != nil {
			log.Fatalf("Create Lease client: %v", err)
		}
		releaser = &n4agent.KubernetesReleaser{Client: client}
	}

	agent := n4agent.New(vip, releaser, log)
	if err := agent.Cleanup(); err != nil {
		log.Fatalf("Withdraw a stale N4 VIP: %v", err)
	}
	if err := os.Remove(*socket); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Fatalf("Remove stale socket: %v", err)
	}
	listener, err := net.Listen("unix", *socket)
	if err != nil {
		log.Fatalf("Listen on %s: %v", *socket, err)
	}
	// The SMF container may run as a different user; the socket is reachable
	// only through the pod's shared volume.
	if err := os.Chmod(*socket, 0o666); err != nil {
		log.Fatalf("Set socket permissions: %v", err)
	}
	log.Infof("Serving the SMF on %s for %s on %s", *socket, prefix, *iface)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	served := make(chan error, 1)
	go func() { served <- agent.Serve(ctx, listener) }()
	select {
	case err := <-served:
		if err != nil {
			log.Errorf("Serve the SMF: %v", err)
		}
	case <-ctx.Done():
		// The SMF container is being stopped as well. Serve returns once the
		// SMF disconnects, which withdraws the VIP and releases the Lease.
		select {
		case <-served:
		case <-time.After(*shutdownWait):
			log.Warnf("The SMF did not disconnect within %s", *shutdownWait)
		}
	}
	if err := agent.Cleanup(); err != nil {
		log.Errorf("Withdraw the N4 VIP on exit: %v", err)
		os.Exit(1)
	}
}
