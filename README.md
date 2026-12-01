# the-police

A Kubernetes operator, written in Go, that does two things on demand:

- **Network isolation**: blocks all traffic between two workloads, each given as a namespace and a pod
  selector, and restores it when turned off. Their other traffic keeps working.
- **Workload hardening**: fills in the security settings of the restricted Pod Security Standard and
  the resource requests that are missing, in one or more namespaces, after a preview of every change.
  It can undo what it did.

Each action is a Kubernetes object, a `NetworkIsolation` or a `WorkloadHardening`. You create it with
`kubectl`, and its status tells you what the operator did, or would do.

## Quick start

You need Docker (or another container runtime kind can use), `kubectl`, Go 1.27 and `make`. kind,
Helm and the linters run through `go run` at pinned versions, so they need no install.

```bash
make kind-up    # kind cluster (one control plane, two workers) and the network policy agent
make deploy     # builds the images, loads them into kind, applies the CRDs and installs the chart
make test       # unit tests, and the reconcilers against a real API server (envtest)
make e2e        # end-to-end checks against the kind cluster
```

Every command targets the kube context `kind-the-police` by name, never the current one.

## Try it by hand

[docs/demo.md](docs/demo.md) is the full walkthrough for a live demo, with what to expect at each step
and the edge cases. The short version:

```bash
alias k='kubectl --context kind-the-police'

# Isolation: four workloads call each other every second and log each result.
k apply -f examples/tenants.yaml
k -n tenant-a logs -f deploy/gateway        # -> dashboard.tenant-b:8080 OK
k apply -f examples/isolation.yaml          # isolate tenant-a/gateway from tenant-b/dashboard
k get netiso                                # Ready True, reason Enforced
k -n tenant-a logs -f deploy/gateway        # -> dashboard.tenant-b:8080 FAIL; the other targets OK
k patch netiso gateway-dashboard --type=merge -p '{"spec":{"enabled":false}}'   # traffic is back

# Hardening: two workloads run as root, two as non-root.
k apply -f examples/hardening-targets.yaml
k apply -f examples/hardening.yaml          # a preview: nothing changes yet
k get harden hardening-demo -o yaml         # what would change, and what is only reported
k patch harden hardening-demo --type=merge -p '{"spec":{"dryRun":false}}'
k get harden -w                             # RollingOut, then Applied
k patch harden hardening-demo --type=merge -p '{"spec":{"undo":true}}'          # Reverted
```

## Network isolation

```yaml
apiVersion: the-police.io/v1alpha1
kind: NetworkIsolation
metadata:
  name: gateway-dashboard
spec:
  a: {namespace: tenant-a, podSelector: {matchLabels: {app: gateway}}}
  b: {namespace: tenant-b, podSelector: {matchLabels: {app: dashboard}}}
  # enabled: false turns it off. evictExistingPods: true on a side cuts its open connections.
```

![How a NetworkIsolation is handled](docs/isolation-flow.svg)

### How it works

- The operator writes two [ClusterNetworkPolicies](https://network-policy-api.sigs.k8s.io/), one per
  side, in the Admin tier. Each one denies its side's traffic to and from the other side. Both are
  owned by the request.
- A Kubernetes NetworkPolicy cannot do this. It only allows traffic, so blocking one pair would mean
  listing everything else as allowed, and a tenant's own policy that allows the pair would still let
  it through. Admin policies are evaluated before any NetworkPolicy, so a tenant cannot undo the
  isolation. [docs/network-isolation.md](docs/network-isolation.md) compares the options I tested.
- kindnet, kind's default network plugin, does not enforce ClusterNetworkPolicies. `make kind-up`
  installs [kube-network-policies](https://github.com/kubernetes-sigs/kube-network-policies), the
  upstream agent that does, as a DaemonSet next to it.

### Decisions

- **Pods that come and go**: the policies select pods by label, so a new pod of either side is
  isolated as soon as the agent learns its address, within about a second of its start, and a pod
  that loses the label is free again. Nothing has to react.
- **One namespace per side**, as in the brief's example. A tenant spread over several namespaces
  takes one request per pair.
- **Open connections**: the policies stop new connections, and a connection opened before the
  isolation keeps working until it closes. `evictExistingPods: true` on a side evicts the pods that
  were running, once per spec generation; their replacements start isolated. Evictions go through the
  eviction API, so a PodDisruptionBudget can hold them back: the request reports `EvictionPending` and
  tries again every 30 seconds. Only pods of a ReplicaSet, StatefulSet, DaemonSet or Job are evicted,
  since those come back; any other pod keeps running, and an event counts them. Evicting a Job's pod
  counts as a failed attempt, so a Job with `backoffLimit: 0` fails.
- **Evidence**: an eviction deletes the pods, with their memory and the files they wrote. When the
  isolation answers an incident, collect what an investigation needs before evicting.
- **Turning it off**: `enabled: false` deletes both policies. Deleting the request deletes them too,
  through the garbage collector, even with the operator stopped. The operator changes nothing else, so
  the previous connectivity comes back as it was.
- **Ready**: `Ready` is `True` only when both policies are applied and the agent runs on every node.
  It shows that the policies exist and the agent is there to enforce them, not that the agent has
  loaded them. On a node where the agent is down, nothing is enforced, so the request reports
  `EnforcerUnavailable` instead of claiming otherwise. A policy deleted or edited by hand is restored.
  A side whose namespace does not exist, as after a typo, selects no pods: the request reports
  `NamespaceNotFound` and looks again every 30 seconds.
- **Never touched**: a request that names a protected namespace (kube-system, kube-public,
  kube-node-lease, local-path-storage, the operator's own and the agent's) is refused before any policy
  is written. Isolating CoreDNS would take the cluster's DNS down.
- **Node ports**: traffic through a NodePort or LoadBalancer Service reaches the pods from the node,
  with the node's address, so no policy that matches pods can block it. The operator cannot close that
  path, so it reports it: the `Exposed` condition lists each such Service that selects isolated pods.

## Workload hardening

```yaml
apiVersion: the-police.io/v1alpha1
kind: WorkloadHardening
metadata:
  name: hardening-demo
spec:
  namespaces: [hardening-demo]
  mode: Safe          # Safe (the default), Restricted or RestrictedOverwrite
  # dryRun: false     applies the changes; dryRun defaults to true, a preview
  # undo: true        takes back what this request set
```

![How a WorkloadHardening is handled](docs/hardening-flow.svg)

### What counts as hardened

The [restricted profile of the Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/):
Kubernetes' own definition, not one I made up. For each container of the Deployments, StatefulSets and
DaemonSets in the namespaces, the operator sets what is missing:

| Field | Safe | Restricted | RestrictedOverwrite |
|---|---|---|---|
| `seccompProfile.type: RuntimeDefault` | set | set | also replaces `Unconfined` |
| `allowPrivilegeEscalation: false` | set | set | also replaces `true`, and turns `privileged` off |
| `runAsNonRoot: true`, with the running UID and GID | only where every pod already runs as non-root | set; reports the pods that will not start | also replaces `false` |
| `capabilities.drop: [ALL]` | only where every pod already runs as non-root | set | also removes added capabilities other than `NET_BIND_SERVICE` |
| `resources.requests` (cpu `100m`, memory `128Mi`) | set | set | set |

### Decisions

- **Evidence, not guesses**: Safe mode reads, from the pod status the kubelet reports, the user each
  container runs as. Only when the workload's rollout has finished, so every pod runs the current
  template, and every pod reports the same non-root user, does it set `runAsNonRoot`, and it pins
  that UID and GID, which changes nothing at runtime. A workload whose pods run as root, or do not
  report their user, gets a finding instead (`RunsAsRoot`, `UnknownUser`). That
  is what keeps hardening from turning a running workload into one that cannot start.
- **Reported, never changed**: limits, `readOnlyRootFilesystem`, host namespaces, `hostPath`,
  `hostPort` and `runAsUser: 0`. A wrong limit gets a pod killed or throttled, and a read-only root file
  system breaks an app that writes to it, so these stay with the workload's owner.
- **Requests**: a container with no cpu or memory request gets the default, set in the chart. `100m`
  and `128Mi` are small enough for almost any node, and take the pod out of the BestEffort class,
  whose pods are the first evicted when a node runs short of memory. They are a floor, not a sizing.
  A container that has a limit but no request is left alone: Kubernetes already uses the limit as the
  request, and a default could be higher than the limit. In a namespace with a LimitRange, resources
  are left to it: it already gives the pods their requests, and a default could replace a larger one
  or break its bounds, so that the pods would not start.
- **Workload types**: Deployments, StatefulSets and DaemonSets, which roll out a template change by
  themselves. Jobs, CronJobs and pods without a controller are not changed, nor Windows pods, which
  cannot take the Linux settings of the restricted profile.
- **Preview**: `dryRun` is true unless set to false. The preview sends the same server-side apply as a
  real run, as a dry run, so what it shows is what the API server would accept for the workload. Its
  pods are checked by admission, such as Pod Security, only when they are created. The status lists,
  for each workload, every change and every finding.
- **Apply**: server-side apply with the field manager `the-police`, so each workload's `managedFields`
  show which fields the operator owns. The label `the-police.io/hardened-by` names the request:
  `kubectl get deploy,sts,ds -A -l the-police.io/hardened-by=<name>` lists everything one request
  changed. After the apply, the status follows each rollout as `kubectl rollout status` would, and
  ends in `Applied` or `RolloutFailed`.
- **Undo**: `undo: true` removes every field the operator set, and puts back the values that
  RestrictedOverwrite replaced, kept in an annotation. It is one apply, so one rollout. While `dryRun`
  is true, it is a preview too. A value is put back only while the annotation and the field are still
  the operator's: an annotation someone else rewrote is ignored, and a field its owner set again
  keeps their value.
- **One run per spec generation**, like a Job: a workload created later is not touched, because
  changing a workload right after its owner deployed it rolls it out a second time. To include new
  workloads, edit the spec: `dryRun: true` previews again, then `dryRun: false` applies. Keeping new
  workloads hardened is admission control's job, since it acts before a pod exists. Once a namespace
  is hardened, label it `pod-security.kubernetes.io/warn: restricted` and
  `pod-security.kubernetes.io/audit: restricted` to see what would be refused, then
  `pod-security.kubernetes.io/enforce: restricted`; or use a Kyverno policy.
- **Never touched**: protected namespaces; namespaces and workloads labeled
  `the-police.io/skip-hardening: "true"`; workloads managed by Argo CD or Flux, whose fix belongs in
  Git; workloads another controller manages, such as a StatefulSet of the Prometheus Operator, which
  would put its own template back. The status says why each one was left alone.
- **Deleting a request changes no workload.** A NetworkIsolation is a lasting state: it owns its
  policies, and the garbage collector deletes them with it, which is what the user asked for. A
  WorkloadHardening is an action with a record, like a Job: deleting the record does not undo the
  action. Owning the workloads would make the garbage collector delete them whole, and reverting on
  delete would need a finalizer, which blocks the deletion while the operator is down. Deleting must
  never make a workload less secure, or roll it out: `undo: true` is the explicit way back, as
  `enabled: false` is for an isolation.

## How it is built

- **controller-runtime**, without the Kubebuilder scaffold. The brief recommends plain client-go, but a
  tool that runs in the cluster and reacts to changes over time needs watches with caches, a work queue
  with retries, leader election and server-side apply. controller-runtime provides them; on client-go
  they would be the same code, written again.
- **CRDs as the interface**: every request goes through the Kubernetes API, so RBAC decides who may
  isolate or harden, the audit log records who did, and `kubectl` is the client. There is no HTTP API
  to secure.
- **One controller per action**, in `internal/isolation` and `internal/hardening`. The decisions,
  such as which policies to write, which pods to evict and what to change on a container, are pure
  functions, tested on their own.
- **High availability**: two replicas with leader election. When the leader shuts down, the standby
  takes over within a few seconds; if the leader crashes, within 15 seconds. Readiness does not
  depend on the lease: a new replica could never become ready while the old one leads, and a rollout
  of the operator would hang. The replicas spread over nodes, and a PodDisruptionBudget lets a node
  drain evict only one at a time.
- **Helm chart** in `charts/the-police`. Its RBAC is generated from the code (`make generate`), and
  the operator runs with the restricted security context it asks of others.

## Paths not taken

The network options, with the tests behind them, are in [docs/network-isolation.md](docs/network-isolation.md).

- **A NetworkPolicy that allows everything except the pair**: NetworkPolicies only allow, so a
  tenant's own policy that allows the pair would let it through.
- **Calico or Cilium, in place of kind's network plugin or chained onto it**: both can deny, but they
  change the cluster the brief asks for, and chaining needs every pod restarted.
- **A node agent of my own, with nftables, eBPF or Tetragon, or a fork of kube-network-policies that
  also cuts open connections**: privileged network code to own and keep correct. Eviction cuts the
  open connections with the API that exists.
- **A service mesh**: it denies only TCP, and only for pods that joined the mesh.
- **An HTTP API instead of CRDs**: it would need its own authentication, authorization and audit log.
- **Installing the network agent from this chart**: the agent is privileged and sees every packet on
  its node. It belongs to whoever runs the cluster's network, and a cluster may already run one.
- **A rollout restart instead of an eviction**: it restarts every pod of the workload, also those the
  selector leaves out, a few at a time, and edits the workload. An eviction stops only the selected
  pods, at once, and edits nothing.
- **Reverting a failed rollout automatically**: a rollout fails for many reasons, and a revert could
  hide one or fight the owner's own fix. The status reports it, and `undo: true` reverts.
- **Running the agent fail-closed**: when it stops, every new connection on its node would be dropped,
  not only the isolated ones, because it checks every packet. The request reports
  `EnforcerUnavailable` instead.

## Testing

| Layer | What it covers | Command |
|---|---|---|
| Unit | Pure functions: the policies, which pods to evict, the hardening plan, skip rules, rollout state | `make test` |
| envtest | Each reconciler against a real API server and etcd, with no controllers: server-side apply, dry runs, ownership, status | `make test` |
| End to end | The whole operator on kind: every path between the two sides (pod address on the same and on another node, TCP, UDP, Service, headless Service), before, during and after an isolation; hardening, rollouts and undo on real Deployments; leader failover | `make e2e` |

The demo app, `cmd/chatter`, has no unit tests: it only calls the other tenants in a loop, and the
end-to-end suite runs it.

### How I verified that isolation blocks traffic

`make e2e` runs [hack/e2e.sh](hack/e2e.sh). It probes every path between two sides from inside the
pods, with `agnhost connect`: before the isolation every path is open; during it, every path between
the two sides is blocked, in both directions, and every other path stays open; after `enabled: false`
every path is open again. A probe that must be blocked gets one try of 3 seconds, and one that must
be open gets three, so a slow start cannot pass for either. The script also checks that the isolation
wins over a tenant NetworkPolicy that allows the pair, that a policy deleted by hand comes back, that
the request reports the agent going down, and that deleting the request with the operator stopped
still restores the traffic.

### Tricky cases

Each test file starts with the basic tests and ends with the tricky cases, each with a comment that
says why it is there. The ones I find trickiest:

- **A limit without a request** (`TestPlanRequests`): Kubernetes fills a missing request with the
  limit. Adding a default request there could exceed the limit, which the API server rejects, or
  change the pod's QoS class.
- **The second run must repeat the first** (`TestReconcileSecondRunKeepsPreviousFields`): server-side
  apply removes the fields an owner leaves out of its next apply. A run that sent only the new fields
  would undo the previous run and roll the pods out twice.
- **An edit updates the policies in place** (`TestReconcileEditUpdatesInPlace`): deleting and
  recreating a policy on an edit would leave a moment with no isolation.
- **Not Ready while the agent is down** (`TestReconcileWaitsForEnforcer`): the policies exist, but a
  node without the agent enforces nothing.
- **Removing every added capability** (`TestReconcileOverwriteRemovesAddedCapabilities`): client-go's
  typed apply configurations drop an empty list, and without the empty list the capability stays.
- **Pods that disagree on their user** (`TestObservedIdentities`): in the middle of a rollout to another
  image, old and new pods run as different users, which is no evidence at all.

CI runs the same `make` targets on every push: tests, linters (golangci-lint, actionlint, zizmor,
shellcheck, helm lint), security scans (govulncheck, gitleaks, trivy, grype) and the end-to-end suite
on kind. Actions are pinned by commit and images by digest.

## Configuration

Helm values (`charts/the-police/values.yaml`):

| Value | Default | Meaning |
|---|---|---|
| `replicas` | `2` | Operator replicas; one holds the lease and acts |
| `logLevel` | `info` | `debug` logs one line per decision |
| `metricsPort`, `healthProbePort` | `8080`, `8081` | `/metrics`, and `/healthz` and `/readyz` |
| `config.protectedNamespaces` | kube-system, kube-public, kube-node-lease, local-path-storage | Never isolated or hardened; the operator's and the agent's namespaces are always added |
| `config.isolation.priority` | `10` | Priority of the policies in the Admin tier; lower wins |
| `config.isolation.enforcer` | `kube-system/kube-network-policies` | The agent's DaemonSet, which `Ready` depends on |
| `config.hardening.defaultRequests` | cpu `100m`, memory `128Mi` | Requests given to containers with none |

The config is read at start; a change rolls the operator. Helm installs CRDs only on the first
install, so apply them before an upgrade: `kubectl apply --server-side -f charts/the-police/crds/`.

Outside the chart, the operator binary takes:

| Flag | Env var | Default | Meaning |
|---|---|---|---|
| `--config` | | `/etc/the-police/config.yaml` | The config file; the chart mounts it from a ConfigMap |
| `--metrics-port` | `METRICS_PORT` | `8080` | Port of `/metrics` |
| `--health-probe-port` | `HEALTH_PROBE_PORT` | `8081` | Port of `/healthz` and `/readyz` |
| `--zap-log-level` | | `info` | `debug` logs one line per decision |
| | `POD_NAMESPACE` | required | The operator's namespace: it holds the leader election lease and is always protected |

A flag wins over its env var.

## Metrics and alerts

`/metrics` serves controller-runtime's metrics and these:

| Metric | What it is |
|---|---|
| `police_isolation_ready{isolation}` | 1 while the isolation is enforced |
| `police_isolation_evictions_total{isolation}` | Pods evicted to cut open connections |
| `police_hardening_changes_total{workload_namespace, field}` | Fields that hardening set |
| `police_hardening_findings{request, workload_namespace, finding}` | What the last run reported without changing; empty after a restart until the next run |
| `police_hardening_rollouts{request, state}` | Rollouts still running or failed after an apply |

Only the leader reconciles, so only it has the `police_` series; `leader_election_master_status` is 1
on the leader and 0 on the standby. Scrape every replica.

The alerts I would start with, and a dashboard query:

```promql
# An isolation someone asked for is not in place.
police_isolation_ready == 0     # for 5m
# A hardening broke a workload.
police_hardening_rollouts{state="failed"} > 0
# What hardening left to the workload owners, such as containers that run as root.
sum by (finding) (police_hardening_findings)
```

## Known limitations

- A connection opened before an isolation keeps working until it closes, unless the side's pods are
  evicted. Pods of other owners, or of none, are not evicted.
- Traffic through a NodePort or LoadBalancer Service, or through any proxy such as an ingress
  controller, is not isolated. NodePort and LoadBalancer Services are reported; ingress controllers
  and other proxies are not. The report is updated when the request or a Service changes, not when
  pods change.
- Isolation needs an agent that enforces ClusterNetworkPolicies. kind does not ship one;
  `make kind-up` installs it. Managed clusters such as EKS have their own agent, which reads a
  different API: the operator does not support it.
- The agent needs the netfilter queue (`nfqueue`) in the nodes' kernel. It works on colima; Docker
  Desktop was not tried.
- On a node where the agent is down, nothing is isolated. The request reports it, but cannot prevent
  it.
- A PodDisruptionBudget the cluster has not processed yet, such as one created seconds before, can
  keep an eviction waiting for up to about 100 seconds. The operator handles four isolations at a
  time, so the others wait only while four are held. In two rare states of a budget, the API refuses
  the eviction instead of asking to wait; the operator then retries with a growing delay and does not
  report `EvictionPending`.
- Hardening changes a workload when asked, not afterwards: new and changed workloads stay as they are.
- Safe mode can still break a workload. `allowPrivilegeEscalation: false` stops setuid binaries and
  file capabilities from granting privileges, and the default seccomp profile blocks a few rarely used
  system calls. The status reports a failed rollout, and undo takes the change back.
- A StatefulSet stops its rollout at a hardened pod that never becomes ready. Undo puts the template
  back, but that pod must then be deleted by hand, because the StatefulSet waits for it first
  ([forced rollback](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#forced-rollback)).
- Safe mode pins the user the pods run as. An image that later runs as another user keeps the pinned
  one until an undo.
- An owner who deploys with server-side apply, which Helm 4 does by default for new releases, cannot
  remove or rename a hardened container: the operator's fields keep it, without an image, and the API
  server refuses that. Undo the hardening first.
- Argo CD's older way of tracking resources, by label, is not detected, so such workloads are
  hardened like any other. The opt-out label covers them.
- An undo removes everything the operator set on a workload, including what an earlier request set,
  and only finds the workloads that this request was the last to harden. The rollout an undo starts
  is not followed.
- Rollouts are followed for 10 minutes. A StatefulSet or DaemonSet that updates its pods only when
  they are deleted, or a paused Deployment, ends as `RolloutFailed`. The rollouts followed include
  those of workloads hardened by an earlier run of the same request, so one that fails for another
  reason shows up too.
- An apply that cannot succeed, such as one an admission webhook refuses, is retried with a growing
  delay until the spec changes.
- Events about a NetworkIsolation are recorded in the `default` namespace, because Kubernetes puts
  events about cluster-wide objects there. Whoever can read events there sees which isolations exist
  and how many pods they evicted, so restrict who can.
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

## Submission notes

### Time spent

Roughly 20 hours of active work over four days, Saturday to Tuesday. I did not track it while
working; the figure comes from the timestamps of my work sessions, with pauses over 30 minutes
removed. About half went into research and design before any code: finding an isolation mechanism
that really denies traffic on kind, then the API, the architecture and the pseudocode of both
controllers. The other half built the operator, the bonus items, the tests and these docs.

### Feedback on the brief

- **Isolation has no deny on stock kind.** NetworkPolicy only adds allows, so blocking one pair means
  allowing everything else, and any other policy that allows the pair, such as a tenant's own, wins.
  ClusterNetworkPolicy, the API that can deny, is not enforced by kind's default network plugin.
  Finding that out and testing the alternatives took most of the research time; I installed the
  upstream kube-network-policies agent. Saying whether an extra cluster component is acceptable would
  make the 4-6 hours realistic and the submissions comparable.
- **Blocking all traffic, and open connections.** The policies stop new connections; a connection
  opened before the isolation survives it. When the goal is to contain a compromise, that matters,
  and the brief could say whether cutting open connections is expected.
- **client-go or a controller.** The brief recommends plain client-go, and controller-runtime without
  a controller, but asks for a service that behaves well over time and as pods come and go, which is
  what a controller does. I built one with controller-runtime; [How it is built](#how-it-is-built)
  says why.
