package service

import (
	"context"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	core "k8s.io/client-go/kubernetes/typed/core/v1"
	discovery "k8s.io/client-go/kubernetes/typed/discovery/v1"
	"k8s.io/client-go/rest"

	"github.com/free5gc/smf/internal/logger"
	"github.com/free5gc/smf/pkg/factory"
)

// activeEndpointSliceManager marks EndpointSlices that SMF Set members write.
const activeEndpointSliceManager = "active-set.smf.free5gc.org"

const activeEndpointSliceRetry = 200 * time.Millisecond

// activeEndpointSlice publishes the active member as the only endpoint of a
// selectorless SBI Service, as soon as it is ready. This replaces the
// readiness probe, an external controller and the EndpointSlice controller
// on the failover path. A member that lost the Lease cannot overwrite the
// slice: it writes only while its Lease term is valid, and the next active
// replaces the endpoint.
type activeEndpointSlice struct {
	services  core.ServicesGetter
	slices    discovery.EndpointSlicesGetter
	namespace string
	service   string
	name      string
	endpoint  discoveryv1.Endpoint
}

func newActiveEndpointSlice(namespace string, config *factory.ActiveSetEndpointSlice) (*activeEndpointSlice, error) {
	podIP := net.ParseIP(os.Getenv("POD_IP"))
	if podIP.To4() == nil {
		return nil, fmt.Errorf("pfcp.activeSetEndpointSlice requires the POD_IP environment variable (IPv4)")
	}
	pod, err := os.Hostname()
	if err != nil {
		return nil, fmt.Errorf("identify SMF Set participant: %w", err)
	}
	restConfig, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("configure EndpointSlice client: %w", err)
	}
	restConfig.Timeout = 2 * time.Second
	coreClient, err := core.NewForConfig(restConfig)
	if err != nil {
		return nil, err
	}
	discoveryClient, err := discovery.NewForConfig(restConfig)
	if err != nil {
		return nil, err
	}
	ready := true
	endpoint := discoveryv1.Endpoint{
		Addresses:  []string{podIP.String()},
		Conditions: discoveryv1.EndpointConditions{Ready: &ready},
		TargetRef: &corev1.ObjectReference{
			Kind: "Pod", Namespace: namespace, Name: pod, UID: types.UID(os.Getenv("POD_UID")),
		},
	}
	if node := os.Getenv("NODE_NAME"); node != "" {
		endpoint.NodeName = &node
	}
	return &activeEndpointSlice{
		services: coreClient, slices: discoveryClient, namespace: namespace,
		service: config.Service, name: config.SliceName(), endpoint: endpoint,
	}, nil
}

// publish retries until the slice names this member, ctx ends, or active
// reports that the Lease term is no longer valid.
func (e *activeEndpointSlice) publish(ctx context.Context, active func() bool) {
	started := time.Now()
	for attempt := 0; ctx.Err() == nil && active(); attempt++ {
		err := e.publishOnce(ctx, active)
		if err == nil {
			logger.MainLog.Infof("Published this SMF as the SBI endpoint of %s in %s",
				e.service, time.Since(started).Round(time.Millisecond))
			return
		}
		if attempt%25 == 0 {
			logger.MainLog.Warnf("Publish SBI EndpointSlice %s: %v", e.name, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(activeEndpointSliceRetry):
		}
	}
}

func (e *activeEndpointSlice) publishOnce(ctx context.Context, active func() bool) error {
	service, err := e.services.Services(e.namespace).Get(ctx, e.service, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if len(service.Spec.Selector) != 0 {
		return fmt.Errorf("service %s has a selector; the active SMF publishes endpoints only for a selectorless Service",
			e.service)
	}
	slices := e.slices.EndpointSlices(e.namespace)
	current, err := slices.Get(ctx, e.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if !active() {
			return nil
		}
		_, err = slices.Create(ctx, e.newSlice(service), metav1.CreateOptions{})
		return err
	}
	if err != nil {
		return err
	}
	if manager := current.Labels[discoveryv1.LabelManagedBy]; manager != activeEndpointSliceManager ||
		current.Labels[discoveryv1.LabelServiceName] != e.service {
		return fmt.Errorf("EndpointSlice %s is managed by %q, not %q", e.name, manager, activeEndpointSliceManager)
	}
	if len(current.Endpoints) == 1 && endpointEqual(current.Endpoints[0], e.endpoint) {
		return nil
	}
	if !active() {
		return nil
	}
	current.Endpoints = []discoveryv1.Endpoint{e.endpoint}
	// The update carries the read resourceVersion and fails on a concurrent change.
	_, err = slices.Update(ctx, current, metav1.UpdateOptions{})
	return err
}

func (e *activeEndpointSlice) newSlice(service *corev1.Service) *discoveryv1.EndpointSlice {
	var ports []discoveryv1.EndpointPort
	for i := range service.Spec.Ports {
		port := service.Spec.Ports[i]
		number := port.TargetPort.IntVal
		if number == 0 {
			number = port.Port
		}
		name, protocol := port.Name, port.Protocol
		ports = append(ports, discoveryv1.EndpointPort{Name: &name, Protocol: &protocol, Port: &number})
	}
	return &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{
			Name: e.name, Namespace: e.namespace,
			Labels: map[string]string{
				discoveryv1.LabelServiceName: e.service,
				discoveryv1.LabelManagedBy:   activeEndpointSliceManager,
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "v1", Kind: "Service", Name: service.Name, UID: service.UID,
			}},
		},
		AddressType: discoveryv1.AddressTypeIPv4,
		Ports:       ports,
		Endpoints:   []discoveryv1.Endpoint{e.endpoint},
	}
}

func endpointEqual(a, b discoveryv1.Endpoint) bool {
	return strings.Join(a.Addresses, ",") == strings.Join(b.Addresses, ",") &&
		a.Conditions.Ready != nil && *a.Conditions.Ready &&
		a.TargetRef != nil && b.TargetRef != nil && a.TargetRef.Name == b.TargetRef.Name &&
		a.TargetRef.UID == b.TargetRef.UID
}
