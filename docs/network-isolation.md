# Network isolation: choosing the enforcement mechanism

The isolation feature must block all traffic between two workloads (namespace + label selector), keep every other flow of both workloads working, and be reversible. This document records how the enforcement mechanism was chosen, what was tested on kind, and what is known not to work.

## Why standard NetworkPolicy is not enough

NetworkPolicy only expresses allows, and the policies that select a pod are additive: the allowed set is the union of every matching policy [1]. There is no way to say "deny B". The usual workaround is a policy that allows everything except the peer, built from negated selectors plus `ipBlock: 0.0.0.0/0` minus the pod CIDR. It was rejected because:

- It widens access. A pod already restricted by another policy (e.g. "only the frontend may call me") becomes reachable from the whole cluster once the "everything except B" allow is added.
- It can be silently defeated. An existing policy that allows the peer keeps allowing it; the union wins.
- `ipBlock` matches pod IPs in conformant implementations [2], so the pod CIDR must be known and excluded. On EKS with the VPC CNI, pods use VPC addresses, so there is no separate range to exclude.
- kindnet's embedded enforcer runs without strict mode [3], so established connections survive a policy change.

## Options considered

| Option | Runs on stock kind | Real deny | Outcome |
|---|---|---|---|
| NetworkPolicy "allow everything except the peer" | yes | no | rejected (above) |
| ClusterNetworkPolicy, Admin tier, `Deny`, enforced by the kube-network-policies agent next to kindnet | yes, plus one DaemonSet | yes | chosen |
| Replace kindnet with Calico or Cilium | no | yes | rejected: changes the cluster the brief asks for |
| Cilium CNI chaining on top of kindnet | partly | yes | rejected: edits the CNI config, existing pods need a restart, heavy install |
| Service mesh L4 deny (e.g. Istio ambient) | partly | TCP only | rejected: UDP and ICMP bypass it, workloads must join the mesh |
| Tetragon, custom eBPF or nftables node agent | yes | yes | rejected: custom privileged dataplane code, too much to own at this scope |

ClusterNetworkPolicy is the SIG Network API for cluster-admin guardrails. It replaced AdminNetworkPolicy and has been `v1beta1` since network-policy-api v0.3.0 [4]. Admin-tier rules are evaluated before namespace NetworkPolicies, and tenants cannot override them. kindnet only wires the standard NetworkPolicy evaluator [3], so enforcing ClusterNetworkPolicy needs the standalone kube-network-policies agent [5], the same SIG Network project that kindnet embeds. kindnet keeps doing pod networking.

## How the tool uses it

Two ClusterNetworkPolicies per isolation request, one with each side as the subject. This is the one for A; the one for B swaps A and B:

```yaml
apiVersion: policy.networking.k8s.io/v1beta1
kind: ClusterNetworkPolicy
spec:
  tier: Admin
  priority: 10
  subject:
    pods:
      namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: tenant-a
      podSelector:
        matchLabels:
          app: gateway
  ingress:
    - action: Deny
      from:
        - pods:
            namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: tenant-b
            podSelector:
              matchLabels:
                app: dashboard
  egress:
    - action: Deny
      to:
        - pods:
            namespaceSelector:
              matchLabels:
                kubernetes.io/metadata.name: tenant-b
            podSelector:
              matchLabels:
                app: dashboard
```

- Egress deny on A blocks A to B; ingress deny on A blocks B to A. No allow rule is added, so nothing else changes.
- The enforcer evaluates the selectors, so pods that come and go are covered without the tool watching pods.
- Turning isolation off deletes both objects. Nothing else was modified, so the previous connectivity comes back.

## Verification on kind

Environment: kind v0.33.0, Kubernetes v1.37.0, one control-plane and two workers on a colima VM (kernel 6.8). kindnet is `kindest/kindnetd:v20260820-69b56db7`, which embeds kube-network-policies at commit f67f0fb and starts its enforcer at boot [3]. The standalone agent is `registry.k8s.io/networking/kube-network-policies:v1.1.3-npa-v1alpha2`, pinned by digest, with network-policy-api v0.3.1 CRDs.

Workloads: A is `tenant-a/gateway`. B is `tenant-b/dashboard`, with one replica on A's node and one on another node. Controls: `tenant-b/other` (B's namespace, different label) and `tenant-c/client`.

| Check | Before | Isolation on | Isolation off |
|---|---|---|---|
| A to B, pod IP, same node, TCP | allow | deny | allow |
| A to B, pod IP, other node, TCP | allow | deny | allow |
| A to B, via Service, TCP | allow | deny | allow |
| A to B, UDP | allow | deny | allow |
| A to B, ICMP | allow | deny | allow |
| B to A, pod IP, both B replicas, TCP | allow | deny | allow |
| B to A, via Service, TCP | allow | deny | allow |
| A to other (B's namespace, not B) | allow | allow | allow |
| A to client, client to A, client to B, other to B | allow | allow | allow |
| A to kube-apiserver, DNS, internet | allow | allow | allow |
| B to A via NodePort on B's own node (same for A to B) | allow | deny | allow |
| B to A via NodePort on any other node (same for A to B) | allow | allow, see below | allow |
| Node host network to A via NodePort (outside traffic) | allow | allow | allow |

Turning isolation off restored every path immediately.

## Known limitation: established connections survive

Two long-lived TCP streams from A to B (same node and other node) were opened before isolation was turned on. They kept flowing in all three scenarios:

1. ClusterNetworkPolicy alone. The agent's ClusterNetworkPolicy plugin has an empty dataplane-sync callback [6], so creating the policy never triggers the strict-mode conntrack sweep that re-checks established flows. Without a trigger, the sweep only runs on its hourly timer [7].
2. Plus a NetworkPolicy that selects no pods. The standard evaluator only triggers the sweep for policies that select pods on that node [8]. No sweep ran.
3. Plus a NetworkPolicy that selects A. The sweep ran twice and the streams still flowed. On the node, kindnet's chain runs before the agent's at the same hook priority (`nft list hooks`), and both use the same conntrack "accepted" label (100 by default, set by neither; `nft` shows it as `ct label 28`) [7]. kindnet marks the flow as accepted again before the agent sees the packet, so the agent's established-flow fast path lets it through.

New connections are always evaluated, because the fast path only applies to established flows. That is why every new-connection check above was denied.

Operational consequence: isolation stops new connections immediately. For an active compromise, also restart the affected pods to drop connections that already exist; the operator evicts them when a side sets `evictExistingPods: true`. Fixing this in the agent (a configurable label, a sync callback for ClusterNetworkPolicy) means patching an upstream SIG project, which is out of scope here.

## Known limitation: NodePort through another node

With isolation on, B still reached A through A's NodePort on every node other than B's own, A's node included; the same held for A to B. kindnet's masquerade rule rewrites the source of pod traffic sent to another node's address to the sending node's IP [13], so the packet reaches the enforcer as node traffic and matches no pod selector. Through the caller's own node it is blocked, because the enforcer's chain runs before source NAT.

More generally, isolation is between pod identities. A relay that replaces the source pod IP (NodePort through another node, a LoadBalancer, an Ingress controller, an egress proxy) is outside it.

## Other caveats

- Fail-open. The agent defaults to `--fail-open=true` [7]. If it dies, packets are not dropped and isolation is silently lifted. Fail-closed would drop new pod traffic on the whole node, because with ClusterNetworkPolicy enabled the agent diverts every packet to userspace [5].
- New pods. Until the agent knows a new pod's IP (up to about one second), its packets can skip evaluation [9]. NRI is active on kind v0.33 (the agent registered with containerd), which narrows the window.
- Host-networked pods are not matched by ClusterNetworkPolicy pod peers (CRD field documentation).
- API maturity. `v1beta1` is a few weeks old and the released agent watches `v1alpha2`. Both versions are served with an identical schema [4].

## Production path (EKS)

EKS with VPC CNI 1.21+ enforces ClusterNetworkPolicy natively, under its own API group `networking.k8s.aws/v1alpha1` [10]. Its schema accepts pod selectors for the subject and for ingress and egress peers [11], so the same policy shape applies and the tool would render that object instead. The AWS agent has open reports that touch exactly these guarantees: rules kept after a ClusterNetworkPolicy is deleted (#805), pods recreated without enforcement (#770), and stale conntrack entries accepting denied connections (#772) [12]. The established-connection and on/off tests must be repeated on the EKS versions in use.

## Method

AI assistants were used to widen the search. Every claim used here was checked against upstream source or documentation at the pinned versions; one assistant cited the wrong upstream issue for a correct claim, and another caught two kindnet facts that had been read from kind's main branch instead of the v0.33.0 tag. Both were corrected before use. The kind results come from running the tests, not from documentation.

## Sources

1. https://kubernetes.io/docs/concepts/services-networking/network-policies/
2. https://github.com/kubernetes/kubernetes/blob/master/test/e2e/network/netpol/network_policy.go ("should allow egress access to server in CIDR block")
3. https://github.com/kubernetes-sigs/kind/blob/v0.33.0/images/kindnetd/cmd/kindnetd/main.go and https://github.com/kubernetes-sigs/kind/blob/v0.33.0/images/kindnetd/go.mod
4. https://github.com/kubernetes-sigs/network-policy-api/releases/tag/v0.3.0
5. https://github.com/kubernetes-sigs/kube-network-policies/blob/main/site/content/docs/concepts/clusternetworkpolicy.md
6. https://github.com/kubernetes-sigs/kube-network-policies/blob/v1.1.3/plugins/npa-v1alpha2/clusternetworkpolicy.go
7. https://github.com/kubernetes-sigs/kube-network-policies/blob/v1.1.3/pkg/dataplane/controller.go and https://github.com/kubernetes-sigs/kube-network-policies/blob/v1.1.3/pkg/cmd/cmd.go
8. https://github.com/kubernetes-sigs/kube-network-policies/blob/v1.1.3/pkg/networkpolicy/networkpolicy.go
9. https://github.com/kubernetes-sigs/kube-network-policies/issues/452
10. https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html
11. https://github.com/aws/amazon-network-policy-controller-k8s/blob/main/api/v1alpha1/clusternetworkpolicy_types.go
12. https://github.com/aws/aws-network-policy-agent/issues/805 , https://github.com/aws/aws-network-policy-agent/issues/770 , https://github.com/aws/aws-network-policy-agent/issues/772
13. https://github.com/kubernetes-sigs/kind/blob/v0.33.0/images/kindnetd/cmd/kindnetd/masq.go
