package service

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes/fake"
)

func sbiService(selector map[string]string) *corev1.Service {
	return &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: "smf-sbi", Namespace: "ns", UID: types.UID("svc-uid")},
		Spec: corev1.ServiceSpec{
			Selector: selector,
			Ports: []corev1.ServicePort{{
				Name: "sbi", Protocol: corev1.ProtocolTCP, Port: 80, TargetPort: intstr.FromInt32(8000),
			}},
		},
	}
}

func testEndpointSlice(client *fake.Clientset, pod, ip string) *activeEndpointSlice {
	ready := true
	node := "worker-a"
	return &activeEndpointSlice{
		services: client.CoreV1(), slices: client.DiscoveryV1(), namespace: "ns",
		service: "smf-sbi", name: "smf-sbi-active",
		endpoint: discoveryv1.Endpoint{
			Addresses:  []string{ip},
			Conditions: discoveryv1.EndpointConditions{Ready: &ready},
			NodeName:   &node,
			TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "ns", Name: pod, UID: types.UID(pod + "-uid")},
		},
	}
}

func getSlice(t *testing.T, client *fake.Clientset) *discoveryv1.EndpointSlice {
	t.Helper()
	slice, err := client.DiscoveryV1().EndpointSlices("ns").Get(context.Background(), "smf-sbi-active", metav1.GetOptions{})
	require.NoError(t, err)
	return slice
}

func always() bool { return true }

func TestActiveEndpointSliceCreatesOwnedSlice(t *testing.T) {
	client := fake.NewSimpleClientset(sbiService(nil))
	publisher := testEndpointSlice(client, "smf-a", "10.244.1.5")

	require.NoError(t, publisher.publishOnce(context.Background(), always))

	slice := getSlice(t, client)
	require.Equal(t, "smf-sbi", slice.Labels[discoveryv1.LabelServiceName])
	require.Equal(t, activeEndpointSliceManager, slice.Labels[discoveryv1.LabelManagedBy])
	// The fake clientset does not validate objects; the API server does.
	for key, value := range slice.Labels {
		require.Empty(t, validation.IsQualifiedName(key), key)
		require.Empty(t, validation.IsValidLabelValue(value), value)
	}
	require.Equal(t, types.UID("svc-uid"), slice.OwnerReferences[0].UID)
	require.Equal(t, int32(8000), *slice.Ports[0].Port, "endpoints must use the target port")
	require.Equal(t, "sbi", *slice.Ports[0].Name)
	require.Len(t, slice.Endpoints, 1)
	require.Equal(t, []string{"10.244.1.5"}, slice.Endpoints[0].Addresses)
	require.Equal(t, "smf-a", slice.Endpoints[0].TargetRef.Name)
}

func TestActiveEndpointSliceReplacesPreviousActive(t *testing.T) {
	client := fake.NewSimpleClientset(sbiService(nil))
	require.NoError(t, testEndpointSlice(client, "smf-a", "10.244.1.5").publishOnce(context.Background(), always))

	require.NoError(t, testEndpointSlice(client, "smf-b", "10.244.2.7").publishOnce(context.Background(), always))

	slice := getSlice(t, client)
	require.Len(t, slice.Endpoints, 1)
	require.Equal(t, "smf-b", slice.Endpoints[0].TargetRef.Name)
	require.Equal(t, []string{"10.244.2.7"}, slice.Endpoints[0].Addresses)
}

func TestActiveEndpointSliceDoesNotWriteWithoutLease(t *testing.T) {
	client := fake.NewSimpleClientset(sbiService(nil))
	require.NoError(t, testEndpointSlice(client, "smf-a", "10.244.1.5").publishOnce(context.Background(), always))

	inactive := func() bool { return false }
	require.NoError(t, testEndpointSlice(client, "smf-b", "10.244.2.7").publishOnce(context.Background(), inactive))
	require.Equal(t, "smf-a", getSlice(t, client).Endpoints[0].TargetRef.Name)

	// publish stops at once when the term is not valid.
	done := make(chan struct{})
	go func() {
		defer close(done)
		testEndpointSlice(client, "smf-b", "10.244.2.7").publish(context.Background(), inactive)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("publish kept retrying without a valid Lease term")
	}
}

func TestActiveEndpointSliceRefusesForeignSlice(t *testing.T) {
	foreign := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Name: "smf-sbi-active", Namespace: "ns", Labels: map[string]string{
			discoveryv1.LabelServiceName: "smf-sbi", discoveryv1.LabelManagedBy: "endpointslice-controller.k8s.io",
		}},
		AddressType: discoveryv1.AddressTypeIPv4,
	}
	client := fake.NewSimpleClientset(sbiService(nil), foreign)

	err := testEndpointSlice(client, "smf-a", "10.244.1.5").publishOnce(context.Background(), always)
	require.ErrorContains(t, err, "managed by")
	require.Empty(t, getSlice(t, client).Endpoints)
}

func TestActiveEndpointSliceRequiresSelectorlessService(t *testing.T) {
	client := fake.NewSimpleClientset(sbiService(map[string]string{"app": "smf"}))

	err := testEndpointSlice(client, "smf-a", "10.244.1.5").publishOnce(context.Background(), always)
	require.ErrorContains(t, err, "selector")
}
