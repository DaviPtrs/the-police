# Limitations and next steps

The README lists the limitations that matter most. This is the full list, with what I would do next.

## Known limitations

### Network isolation

- A connection opened before an isolation keeps working until it closes, unless the side's pods are
  evicted. Pods of other owners, or of none, are not evicted.
- Traffic that enters a NodePort or LoadBalancer Service on another node, or goes through any proxy
  such as an ingress controller, is not isolated. NodePort and LoadBalancer Services are reported;
  ingress controllers and other proxies are not. The report is updated when the request or a Service
  changes, not when pods change.
- Isolation needs an agent that enforces ClusterNetworkPolicies. kind does not ship one;
  `make kind-up` installs it. Managed clusters such as EKS have their own agent, which reads a
  different API: the operator does not support it.
- The agent needs the netfilter queue (`nfqueue`) in the nodes' kernel. It works on colima; Docker
  Desktop was not tried.
- On a node where the agent is down, nothing is isolated. The request reports it, but cannot prevent
  it.
- A node that the agent's DaemonSet does not target, such as a Windows node, runs isolated pods
  without enforcement, and `Ready` does not show it.
- A PodDisruptionBudget the cluster has not processed yet, such as one created seconds before, can
  keep an eviction waiting for up to about 100 seconds. The operator handles four isolations at a
  time, so the others wait only while four are held. In two rare states of a budget, the API refuses
  the eviction instead of asking to wait; the operator then retries with a growing delay and does not
  report `EvictionPending`.
- Events about a NetworkIsolation are recorded in the `default` namespace, because Kubernetes puts
  events about cluster-wide objects there. Whoever can read events there sees which isolations exist
  and how many pods they evicted, so restrict who can.

### Workload hardening

- Hardening changes a workload when asked, not afterwards: new and changed workloads stay as they are.
- Safe mode can still break a workload. `allowPrivilegeEscalation: false` stops setuid binaries and
  file capabilities from granting privileges, and the default seccomp profile blocks a few rarely used
  system calls. The status reports a failed rollout, and undo takes the change back.
- A StatefulSet stops its rollout at a hardened pod that never becomes ready. Undo puts the template
  back, but that pod must then be deleted by hand, because the StatefulSet waits for it first
  ([forced rollback](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#forced-rollback)).
- Safe mode needs the kubelet to report each container's user, which it does from Kubernetes 1.33
  with a container runtime that supports it. On older nodes every workload gets `UnknownUser`, and
  Safe mode never sets `runAsNonRoot`.
- Safe mode pins the user the pods run as. An image that later runs as another user keeps the pinned
  one until an undo.
- An owner who deploys with server-side apply, which Helm 4 does by default for new releases, cannot
  remove or rename a hardened container: the operator's fields keep it, without an image, and the API
  server refuses that. Undo the hardening first.
- Argo CD's older way of tracking resources, by label, and the workloads of a Flux HelmRelease are
  not detected, so they are hardened like any other. The opt-out label covers them.
- An undo removes everything the operator set on a workload, including what an earlier request set,
  and only finds the workloads that this request was the last to harden. The rollout an undo starts
  is not followed.
- Rollouts are followed for 10 minutes. A StatefulSet or DaemonSet that updates its pods only when
  they are deleted, or a paused Deployment, ends as `RolloutFailed`. The rollouts followed include
  those of workloads hardened by an earlier run of the same request, so one that fails for another
  reason shows up too.
- An apply that cannot succeed, such as one an admission webhook refuses, is retried with a growing
  delay until the spec changes.

### Operations

- `/metrics` is plain HTTP without authentication, and the metric labels name the requests, which can
  reveal an incident being handled.
- Upgrading the chart does not upgrade the CRDs.

## What I would do with more time

- A web UI for people who do not write YAML, to create, preview and turn off requests and to edit the
  operator's config. It would run on the user's machine, as a `kubectl` plugin serving on localhost
  with the user's own credentials, so RBAC and the audit log still see the person. Served from the
  cluster, every action would run as the operator.
- Reload the config without a restart.
- Support the network policy agent of a managed cluster, starting with EKS.
- Keep hardened namespaces hardened: ship the matching Pod Security Admission labels or Kyverno
  policies, or watch workloads and report the new ones.
- Authenticate `/metrics`, or restrict it with a NetworkPolicy.
- Suggest limits from observed usage, for example from Vertical Pod Autoscaler recommendations.
- Harden CronJobs.
- Warn when a cluster-wide network policy from another tool could override the isolation.

## What I would do with more time (but more technical)

These need some knowledge of how the operator is built.

- Report an apply the API server refuses, such as one an admission webhook rejects, as a finding of
  that workload instead of retrying it.
- Delete the policies left by a request deleted with `--cascade=orphan`: they keep the isolation in
  place with no request to show or end it.
- Check at start that the cluster serves both ClusterNetworkPolicy versions in use: the operator
  writes `v1beta1`, the agent reads `v1alpha2`.
- Test the agent under a flood of new connections: it fails open, so packets that overflow its queue
  may pass unchecked.
- Keep in memory only the pods of the namespaces in use, not every pod of the cluster.
