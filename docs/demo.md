# Manual demo

A walkthrough to run by hand on the kind cluster, in the order of a live demo. `make e2e` runs the
same checks, and more, automatically.

Every command names the kind context, so none of them can reach another cluster:

```bash
alias k='kubectl --context kind-the-police'
```

## 0. Prerequisites

Docker, or another container runtime kind can use, `kubectl`, Go 1.27 and `make`. kind, Helm and
the linters run through `go run` at pinned versions, so they need no install.

## 1. Cluster and operator

```bash
make kind-up    # kind cluster with two workers, and the agent that enforces ClusterNetworkPolicies
make deploy     # builds the images, loads them into kind, applies the CRDs and installs the chart
k -n the-police-station get pods
```

Two replicas run. One holds the lease and acts; the other is ready to take over.

## 2. Network isolation

### 2.1 Four workloads that talk to each other

```bash
k apply -f examples/tenants.yaml
k -n tenant-a wait deploy/gateway --for=condition=Available --timeout=120s
k -n tenant-a logs -f deploy/gateway
```

Each pod calls the other three once a second, with a new connection each time, and logs the result.
It also logs each call it receives:

```
-> dashboard.tenant-b:8080 OK
-> other.tenant-b:8080 OK
-> client.tenant-c:8080 OK
<- "dashboard.tenant-b"
```

### 2.2 Isolate gateway (tenant-a) from dashboard (tenant-b)

```bash
k apply -f examples/isolation.yaml
k get netiso
k get clusternetworkpolicies
```

`Ready` is `True` with reason `Enforced`. The operator made two ClusterNetworkPolicies, one per side,
owned by the request. The gateway log turns to:

```
-> dashboard.tenant-b:8080 FAIL: ... context deadline exceeded
-> other.tenant-b:8080 OK
-> client.tenant-c:8080 OK
```

`other`, in the same namespace as `dashboard`, and `client` keep talking to both. Calls from
dashboard to gateway fail the same way: the isolation works in both directions.

### 2.3 Turn it off, and on again

```bash
k patch netiso gateway-dashboard --type=merge -p '{"spec":{"enabled":false}}'
k get netiso                 # Ready False, reason Disabled: both policies are deleted
k -n tenant-a logs deploy/gateway --since=5s
k patch netiso gateway-dashboard --type=merge -p '{"spec":{"enabled":true}}'
```

The gateway reaches dashboard again a moment after the policies go.

### 2.4 Delete it

```bash
k delete netiso gateway-dashboard
k get clusternetworkpolicies   # gone: the garbage collector deletes what the request owned
```

Deleting the request also ends the isolation, even with the operator stopped.

### 2.5 Edges (optional)

Cut the connections that were open before the isolation. The policies stop new connections only, so
the operator can evict the pods of a side; their replacements start isolated:

```bash
k apply -f examples/isolation.yaml
k patch netiso gateway-dashboard --type=merge -p '{"spec":{"a":{"evictExistingPods":true}}}'
k -n tenant-a get pods -w   # the old gateway pod terminates and a new one starts
k get netiso gateway-dashboard -o jsonpath='{.status.eviction}'
```

A node port opens a path the isolation cannot cover: traffic through it comes from the node, not
from the other side's pod. The status says so:

```bash
k -n tenant-b expose deploy/dashboard --name=dashboard-nodeport --type=NodePort --port=8080
k get netiso                # the Exposed column turns True
k get netiso gateway-dashboard -o jsonpath='{.status.conditions[?(@.type=="Exposed")].message}'
k -n tenant-b delete service dashboard-nodeport
```

A request that names a protected namespace is refused before any policy is written:

```bash
k apply -f - <<'EOF'
apiVersion: the-police.io/v1alpha1
kind: NetworkIsolation
metadata:
  name: try-kube-system
spec:
  a: {namespace: kube-system, podSelector: {matchLabels: {k8s-app: kube-dns}}}
  b: {namespace: tenant-a, podSelector: {matchLabels: {app: gateway}}}
EOF
k get netiso try-kube-system   # Ready False, reason ProtectedNamespace
k delete netiso try-kube-system
```

## 3. Workload hardening

### 3.1 Four workloads with no securityContext and no resources

```bash
k apply -f examples/hardening-targets.yaml
k -n hardening-demo wait deploy --all --for=condition=Available --timeout=180s
```

`nginx` and `agnhost` run as root. `nginx-unprivileged` runs as UID 101 and `chatter` as UID 65532.

### 3.2 Preview

```bash
k apply -f examples/hardening.yaml   # mode Safe; dryRun is true unless set to false
k get harden
k get harden hardening-demo -o yaml  # status.workloads lists the changes and the findings
```

Nothing changed yet: the preview runs the same server-side apply as a dry run. For
`nginx-unprivileged`, whose pods report UID 101:

```
nginx: securityContext.seccompProfile.type = RuntimeDefault
nginx: securityContext.allowPrivilegeEscalation = false
nginx: securityContext.runAsNonRoot = true
nginx: securityContext.runAsUser = 101
nginx: securityContext.runAsGroup = 101
nginx: securityContext.capabilities.drop = [ALL]
nginx: resources.requests.cpu = 100m
nginx: resources.requests.memory = 128Mi
```

`nginx` and `agnhost` get only what cannot break them, and a `RunsAsRoot` finding: nothing proves
they can run as non-root.

### 3.3 Apply

```bash
k patch harden hardening-demo --type=merge -p '{"spec":{"dryRun":false}}'
k get harden -w   # RollingOut until every changed workload rolled out, then Applied
k -n hardening-demo get deploy -L the-police.io/hardened-by
k -n hardening-demo get deploy nginx-unprivileged -o jsonpath='{.spec.template.spec.containers[0].securityContext}'
k -n hardening-demo get deploy chatter -o yaml --show-managed-fields | grep -B2 -A2 'manager: the-police'
```

The operator owns the fields it set, as the field manager `the-police`.

### 3.4 Undo

```bash
k patch harden hardening-demo --type=merge -p '{"spec":{"undo":true}}'
k get harden                                       # reason Reverted
k -n hardening-demo get deploy -L the-police.io/hardened-by   # the label is gone too
```

### 3.5 What Safe mode protects you from

The undo rolled the pods out again. The operator trusts the user a pod reports only once every pod
runs the current template, so wait for the rollouts first; before that, the preview says
`MayNotStart` instead of `WillNotStart`.

```bash
for d in nginx nginx-unprivileged agnhost chatter; do k -n hardening-demo rollout status deploy/$d; done
k apply -f - <<'EOF'
apiVersion: the-police.io/v1alpha1
kind: WorkloadHardening
metadata:
  name: hardening-demo-restricted
spec:
  namespaces: [hardening-demo]
  mode: Restricted
EOF
k get harden hardening-demo-restricted -o yaml | grep WillNotStart
```

Restricted sets `runAsNonRoot` even where the pods run as root, and the preview warns that those pods
would not start.

## 4. Metrics and logs

Only the replica that holds the lease reconciles, so read its metrics:

```bash
leader=$(k -n the-police-station get lease the-police -o jsonpath='{.spec.holderIdentity}')
k get --raw "/api/v1/namespaces/the-police-station/pods/${leader%%_*}:8080/proxy/metrics" | grep '^police_'
k -n the-police-station logs "${leader%%_*}" | tail
```

Set the Helm value `logLevel` to `debug` for one log line per decision.

## 5. Automated checks

```bash
make test   # unit tests and envtest, a real API server without controllers
make e2e    # everything above, and more, against the kind cluster
```

## 6. Clean up

```bash
k delete -f examples/hardening.yaml -f examples/isolation.yaml --ignore-not-found
k delete harden hardening-demo-restricted --ignore-not-found
k delete -f examples/hardening-targets.yaml -f examples/tenants.yaml --ignore-not-found
go run sigs.k8s.io/kind@v0.33.0 delete cluster --name the-police
```
