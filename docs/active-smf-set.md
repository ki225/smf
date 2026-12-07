# Run an SSET SMF Set in active–backup mode

Run two SMF Pods in the same Kubernetes namespace on different nodes. Both
Pods use the same `smfSetId` and MongoDB database, and have distinct reachable
N4 addresses. Each member advertises the other member's N4 address. Point SBI
clients at a stable Service that selects both Pods and use `GET /readyz` as the
Service readiness probe. A standby has no SBI listener until it wins the Lease.

```yaml
configuration:
  pfcp:
    associationMode: sset
    activeSetLease: true
    smfSetId: setha.smfset.example.org
    ssetPeerAddresses: ["192.0.2.31"] # N4 IP of the other member
```

Keep the deployment's existing PFCP addresses and UPF topology configuration.
Use the stable SBI Service address as the SMF's advertised SBI address.
Set `SMF_CONTEXT_MONGODB_URI` on both Pods and omit `ssetStandby`. The service
account needs this namespaced Role rule, granted through a RoleBinding.

```yaml
apiGroups: ["coordination.k8s.io"]
resources: ["leases"]
verbs: ["get", "create", "update"]
```

The Lease name is derived from the Set FQDN. The Active starts serving SBI after
at least one configured UPF association is usable. A successor tries
Association Update first, and runs Setup only if the peer explicitly reports
that the association is absent. The Lease expires on an abrupt stop. The
successor also honors the existing Session Owner and interrupted-operation
rules before it can change a recovered Session.

The peer must support SSET. For end-to-end validation, terminate the Active
while keeping the UPF up, and verify that the successor can use the existing
UP F-SEID. Lease loss stops new local operations and PFCP writes. Packets
already sent before demotion remain subject to the peer's fencing behavior.
