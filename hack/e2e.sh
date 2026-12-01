#!/usr/bin/env bash
# End-to-end checks of NetworkIsolation and WorkloadHardening on the kind cluster, against the
# operator that make deploy installs. Probes run inside the pods with agnhost connect. A probe
# expected to be blocked gets one 3s try and one expected to be open gets up to three, so a slow
# start cannot pass for either result. KEEP=1 leaves the workloads in place for debugging.
set -euo pipefail
cd "$(dirname "$0")"

K="kubectl --context kind-the-police"
CNP=clusternetworkpolicies.policy.networking.k8s.io
OPERATOR="--namespace the-police-station deployment/the-police"
failures=0

pod() { $K -n "$1" get pod -l "app=$2" ${3:+--field-selector "spec.nodeName=$3"} -o jsonpath='{.items[0].metadata.name}'; }
pod_ip() { $K -n "$1" get pod "$2" -o jsonpath='{.status.podIP}'; }

# connects reports whether pod $2 in namespace $1 reaches $4 over protocol $3.
connects() { $K -n "$1" exec "$2" -- /agnhost connect --timeout=3s --protocol="$3" "$4" >/dev/null 2>&1; }

check() {
  local desc=$1 got=$2 want=$3
  if [ "$got" = "$want" ]; then
    echo "  ok        $desc: $got"
  else
    echo "  MISMATCH  $desc: want $want, got $got"
    failures=$((failures + 1))
  fi
}

# expect checks one probe: expect open|blocked description namespace pod protocol target.
expect() {
  local want=$1 desc=$2 got=blocked tries=1
  shift 2
  if [ "$want" = open ]; then tries=3; fi
  for _ in $(seq "$tries"); do
    if connects "$@"; then got=open; break; fi
  done
  check "$desc" "$got" "$want"
}

# until_state waits up to about 30s for a probe to reach a state, since the agent applies a policy
# change a moment after the operator reports it: until_state open|blocked namespace pod protocol target.
until_state() {
  local want=$1 got
  shift
  for _ in $(seq 8); do
    if connects "$@"; then got=open; else got=blocked; fi
    if [ "$got" = "$want" ]; then return 0; fi
    sleep 1
  done
  return 1
}

# until_talker_steady waits up to 30s for talker's last 3 seconds of calls to all succeed. Its first
# calls can time out while the listener Service is still being set up, and each failure drops the
# kept-alive connection, so the test must start from an open one.
until_talker_steady() {
  local recent
  for _ in $(seq 30); do
    recent=$($K -n e2e-a logs deployment/talker --since=3s 2>/dev/null)
    if [ "$(grep -c 'listener.e2e-b:8080 OK' <<<"$recent")" -ge 2 ] && ! grep -q FAIL <<<"$recent"; then return 0; fi
    sleep 1
  done
  return 1
}

# expect_reason waits for the Ready reason of a resource, such as netiso/e2e-ab or harden/x.
expect_reason() {
  local got
  if ! $K wait "$1" --for=jsonpath='{.status.conditions[?(@.type=="Ready")].reason}'="$2" --timeout=90s >/dev/null 2>&1; then
    got=$($K get "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}')
  else
    got=$2
  fi
  check "$1 Ready reason" "$got" "$2"
}

isolate() {
  $K apply -f - >/dev/null <<EOF
apiVersion: the-police.io/v1alpha1
kind: NetworkIsolation
metadata:
  name: $1
spec:
  a: {namespace: e2e-a, podSelector: {matchLabels: {app: $2}}}
  b: {namespace: e2e-b, podSelector: {matchLabels: {app: $3}}}
EOF
}

# matrix checks every path between a and b, expected $1, and the paths around them, always open.
matrix() {
  local pair=$1
  expect "$pair" "a -> b, same node, tcp" e2e-a "$A" tcp "$B_NEAR_IP:8080"
  expect "$pair" "a -> b, other node, tcp" e2e-a "$A" tcp "$B_FAR_IP:8080"
  expect "$pair" "a -> b, other node, udp" e2e-a "$A" udp "$B_FAR_IP:8081"
  expect "$pair" "a -> b, service" e2e-a "$A" tcp "b.e2e-b:8080"
  expect "$pair" "a -> b, headless service" e2e-a "$A" tcp "b-headless.e2e-b:8080"
  expect "$pair" "b -> a, same node, tcp" e2e-b "$B_NEAR" tcp "$A_IP:8080"
  expect "$pair" "b -> a, other node, tcp" e2e-b "$B_FAR" tcp "$A_IP:8080"
  expect "$pair" "b -> a, other node, udp" e2e-b "$B_FAR" udp "$A_IP:8081"
  expect open "a -> c" e2e-a "$A" tcp "$C_IP:8080"
  expect open "c -> a" e2e-c "$C" tcp "$A_IP:8080"
  expect open "b -> c" e2e-b "$B_FAR" tcp "$C_IP:8080"
  expect open "c -> b" e2e-c "$C" tcp "$B_FAR_IP:8080"
  expect open "a -> kubernetes API" e2e-a "$A" tcp "kubernetes.default:443"
}

cleanup() {
  $K -n kube-system patch ds kube-network-policies --type=json \
    -p '[{"op":"remove","path":"/spec/template/spec/nodeSelector/e2e"}]' >/dev/null 2>&1 || true
  if [ -n "${OPERATOR_REPLICAS:-}" ]; then
    # shellcheck disable=SC2086 # OPERATOR holds the namespace flag and the deployment.
    $K scale $OPERATOR --replicas="$OPERATOR_REPLICAS" >/dev/null 2>&1 || true
  fi
  $K delete netiso e2e-ab e2e-stream --ignore-not-found >/dev/null 2>&1 || true
  $K -n e2e-b delete networkpolicy allow-a --ignore-not-found >/dev/null 2>&1 || true
  $K delete -f ../examples/isolation.yaml --ignore-not-found >/dev/null 2>&1 || true
  $K delete -f ../examples/hardening.yaml --ignore-not-found >/dev/null 2>&1 || true
  $K delete -f ../examples/hardening-targets.yaml --ignore-not-found --wait=false >/dev/null 2>&1 || true
  $K delete -f ../examples/tenants.yaml --ignore-not-found --wait=false >/dev/null 2>&1 || true
  if [ "${KEEP:-}" != 1 ]; then
    $K delete -f e2e-workloads.yaml --ignore-not-found --wait=false >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

# The GC check scales the operator to zero; cleanup puts this number back.
# shellcheck disable=SC2086 # OPERATOR holds the namespace flag and the deployment.
OPERATOR_REPLICAS=$($K get $OPERATOR -o jsonpath='{.spec.replicas}')

echo "=== workloads"
$K apply -f e2e-workloads.yaml >/dev/null
for d in e2e-a/a e2e-b/b e2e-c/c e2e-a/talker e2e-b/listener; do
  $K -n "${d%/*}" rollout status "deployment/${d#*/}" --timeout=180s >/dev/null
done
A=$(pod e2e-a a)
C=$(pod e2e-c c)
B_NEAR=$(pod e2e-b b the-police-worker)
B_FAR=$(pod e2e-b b the-police-worker2)
A_IP=$(pod_ip e2e-a "$A")
C_IP=$(pod_ip e2e-c "$C")
B_NEAR_IP=$(pod_ip e2e-b "$B_NEAR")
B_FAR_IP=$(pod_ip e2e-b "$B_FAR")
CP_IP=$($K get node the-police-control-plane -o jsonpath='{.status.addresses[?(@.type=="InternalIP")].address}')

echo "=== before any isolation, every path is open"
# A Service rejects connections until its endpoints reach kube-proxy, which can lag behind the
# rollout, and a rejected probe fails at once instead of waiting out its 3s timeout.
until_state open e2e-a "$A" tcp "b.e2e-b:8080" || true
until_state open e2e-a "$A" tcp "b-headless.e2e-b:8080" || true
matrix open

echo "=== a connection opened before an isolation survives it (known limit); eviction cuts it"
if ! until_talker_steady; then
  echo "talker never reached listener steadily, so there is no open connection to test"
  exit 1
fi
isolate e2e-stream talker listener
expect_reason netiso/e2e-stream Enforced
survived=true
for _ in $(seq 5); do
  sleep 1
  recent=$($K -n e2e-a logs deployment/talker --since=2s)
  if ! grep -q 'listener.e2e-b:8080 OK' <<<"$recent" || grep -q FAIL <<<"$recent"; then survived=false; fi
done
check "talker keeps its open connection to listener" "$survived" true
old_talker=$(pod e2e-a talker)
$K patch netiso e2e-stream --type=merge -p '{"spec":{"a":{"evictExistingPods":true}}}' >/dev/null
$K -n e2e-a wait "pod/$old_talker" --for=delete --timeout=90s >/dev/null
$K -n e2e-a rollout status deployment/talker --timeout=90s >/dev/null
cut=false
for _ in $(seq 15); do
  if $K -n e2e-a logs deployment/talker --since=3s 2>/dev/null | grep -q 'listener.e2e-b:8080 FAIL'; then cut=true; break; fi
  sleep 1
done
check "the talker that replaced the evicted one cannot reach listener" "$cut" true
check "eviction recorded as completed" "$($K get netiso e2e-stream -o jsonpath='{.status.eviction.completedAt}' | grep -c . || true)" 1
$K delete netiso e2e-stream >/dev/null

echo "=== isolation of a and b"
isolate e2e-ab a b
expect_reason netiso/e2e-ab Enforced
if ! until_state blocked e2e-a "$A" tcp "$B_FAR_IP:8080"; then
  echo "a still reaches b while the isolation is Enforced: is the agent running, with nfqueue in the node kernel?"
  exit 1
fi
matrix blocked

echo "=== a policy deleted by hand comes back"
$K delete "$CNP/the-police-e2e-ab-a" >/dev/null
if $K wait "$CNP/the-police-e2e-ab-a" --for=create --timeout=30s >/dev/null 2>&1; then got=restored; else got=missing; fi
check "the-police-e2e-ab-a" "$got" restored

echo "=== known limit: a NodePort reached through another node is not isolated, and the status says so"
expect open "a -> b, NodePort via the control-plane node" e2e-a "$A" tcp "$CP_IP:30081"
check "e2e-ab Exposed" "$($K get netiso e2e-ab -o jsonpath='{.status.conditions[?(@.type=="Exposed")].status}')" True
# A node port opened after the isolation shows up too: the operator watches Services.
$K apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Service
metadata:
  name: a-nodeport
  namespace: e2e-a
spec:
  type: NodePort
  selector:
    app: a
  ports:
    - port: 8080
EOF
warned=false
for _ in $(seq 30); do
  if $K get netiso e2e-ab -o jsonpath='{.status.conditions[?(@.type=="Exposed")].message}' | grep -q 'e2e-a/a-nodeport'; then warned=true; break; fi
  sleep 1
done
check "a NodePort Service created after the isolation is reported" "$warned" true
$K -n e2e-a delete service a-nodeport >/dev/null

echo "=== the isolation wins over a tenant NetworkPolicy that allows a into b"
$K apply -f - >/dev/null <<'EOF'
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-a
  namespace: e2e-b
spec:
  podSelector:
    matchLabels:
      app: b
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: e2e-a
EOF
# c -> b turning blocked proves the NetworkPolicy is in force before a -> b is checked.
until_state blocked e2e-c "$C" tcp "$B_FAR_IP:8080" || true
expect blocked "c -> b, which the NetworkPolicy does not allow" e2e-c "$C" tcp "$B_FAR_IP:8080"
expect blocked "a -> b, which the NetworkPolicy allows" e2e-a "$A" tcp "$B_FAR_IP:8080"
$K -n e2e-b delete networkpolicy allow-a >/dev/null

echo "=== the isolation is not Ready while the agent is down"
$K -n kube-system patch ds kube-network-policies --type=json \
  -p '[{"op":"add","path":"/spec/template/spec/nodeSelector/e2e","value":"no-node"}]' >/dev/null
expect_reason netiso/e2e-ab EnforcerUnavailable
$K -n kube-system patch ds kube-network-policies --type=json \
  -p '[{"op":"remove","path":"/spec/template/spec/nodeSelector/e2e"}]' >/dev/null
$K -n kube-system rollout status ds/kube-network-policies --timeout=180s >/dev/null
expect_reason netiso/e2e-ab Enforced

# Checked before the failover below, while the pod that evicted pods and recorded events still runs:
# a denied event is only a log line, so no probe would notice it.
echo "=== the operator serves metrics, has one leader and has hit no permission error"
# Every replica serves leader_election_master_status; only the leader runs controllers and serves
# the reconcile metrics, and the Service can answer from either.
if $K get --raw "/api/v1/namespaces/the-police-station/services/the-police-metrics:metrics/proxy/metrics" |
  grep -q '^leader_election_master_status'; then got=served; else got=missing; fi
check "metrics through the Service" "$got" served
leaders=0
for p in $($K -n the-police-station get pods -l app.kubernetes.io/name=the-police -o jsonpath='{.items[*].metadata.name}'); do
  status=$($K get --raw "/api/v1/namespaces/the-police-station/pods/$p:8080/proxy/metrics" |
    awk '/^leader_election_master_status/ {print $2}')
  leaders=$((leaders + ${status:-0}))
done
check "replicas reporting themselves leader" "$leaders" 1
holder=$($K -n the-police-station get lease the-police -o jsonpath='{.spec.holderIdentity}')
ready=$($K get --raw "/api/v1/namespaces/the-police-station/pods/${holder%%_*}:8080/proxy/metrics" |
  awk '/^police_isolation_ready\{isolation="e2e-ab"\}/ {print $2}')
check "police_isolation_ready of e2e-ab on the leader" "$ready" 1
forbidden=$($K -n the-police-station logs -l app.kubernetes.io/name=the-police --tail=-1 | grep -ci forbidden || true)
check "permission errors in the operator logs" "$forbidden" 0

echo "=== another replica takes the lease over when the leader goes away"
leader=$($K -n the-police-station get lease the-police -o jsonpath='{.spec.holderIdentity}')
$K -n the-police-station delete pod "${leader%%_*}" --wait=false >/dev/null
took_over=false
for _ in $(seq 60); do
  holder=$($K -n the-police-station get lease the-police -o jsonpath='{.spec.holderIdentity}')
  if [ -n "$holder" ] && [ "${holder%%_*}" != "${leader%%_*}" ]; then took_over=true; break; fi
  sleep 0.5
done
check "lease held by another replica" "$took_over" true

# The new leader reconciles this change.
echo "=== enabled=false restores every path"
$K patch netiso e2e-ab --type=merge -p '{"spec":{"enabled":false}}' >/dev/null
expect_reason netiso/e2e-ab Disabled
until_state open e2e-a "$A" tcp "$B_FAR_IP:8080" || true
matrix open

echo "=== deleting the isolation with the operator stopped still restores the traffic"
$K patch netiso e2e-ab --type=merge -p '{"spec":{"enabled":true}}' >/dev/null
expect_reason netiso/e2e-ab Enforced
until_state blocked e2e-a "$A" tcp "$B_FAR_IP:8080" || true
# shellcheck disable=SC2086 # OPERATOR holds the namespace flag and the deployment.
$K scale $OPERATOR --replicas=0 >/dev/null
$K -n the-police-station wait pod -l app.kubernetes.io/name=the-police --for=delete --timeout=90s >/dev/null 2>&1 || true
$K delete netiso e2e-ab >/dev/null
$K wait "$CNP/the-police-e2e-ab-a" "$CNP/the-police-e2e-ab-b" --for=delete --timeout=90s >/dev/null 2>&1 || true
until_state open e2e-a "$A" tcp "$B_FAR_IP:8080" || true
expect open "a -> b once the garbage collector removed the policies" e2e-a "$A" tcp "$B_FAR_IP:8080"
# shellcheck disable=SC2086 # OPERATOR holds the namespace flag and the deployment.
$K scale $OPERATOR --replicas="$OPERATOR_REPLICAS" >/dev/null
# shellcheck disable=SC2086 # OPERATOR holds the namespace flag and the deployment.
$K rollout status $OPERATOR --timeout=120s >/dev/null

echo "=== the examples in the README still deploy"
$K apply -f ../examples/tenants.yaml >/dev/null
for d in tenant-a/gateway tenant-b/dashboard tenant-b/other tenant-c/client; do
  $K -n "${d%/*}" rollout status "deployment/${d#*/}" --timeout=120s >/dev/null
done
$K apply -f ../examples/isolation.yaml >/dev/null
expect_reason netiso/gateway-dashboard Enforced

# security_field prints a securityContext field of the first container of a hardening-demo
# deployment: security_field deployment field.
security_field() { $K -n hardening-demo get deployment "$1" -o jsonpath="{.spec.template.spec.containers[0].securityContext.$2}"; }

echo "=== hardening: a preview lists the changes and makes none"
$K apply -f ../examples/hardening-targets.yaml >/dev/null
for d in nginx nginx-unprivileged agnhost chatter; do
  $K -n hardening-demo rollout status "deployment/$d" --timeout=180s >/dev/null
done
generations=$($K -n hardening-demo get deployments -o jsonpath='{.items[*].metadata.generation}')
$K apply -f ../examples/hardening.yaml >/dev/null
expect_reason harden/hardening-demo Previewed
check "workloads the preview would change" "$($K get harden hardening-demo -o jsonpath='{.status.summary.changed}')" 4
check "deployment generations after the preview" "$($K -n hardening-demo get deployments -o jsonpath='{.items[*].metadata.generation}')" "$generations"

echo "=== hardening: Safe mode requires non-root only where the pods already run as non-root"
$K patch harden hardening-demo --type=merge -p '{"spec":{"dryRun":false}}' >/dev/null
# Applied comes only once every rollout finished, so every hardened pod started.
expect_reason harden/hardening-demo Applied
for d in nginx-unprivileged=101 chatter=65532; do
  check "${d%=*} runAsNonRoot" "$(security_field "${d%=*}" runAsNonRoot)" true
  check "${d%=*} runAsUser, the user its pods ran as" "$(security_field "${d%=*}" runAsUser)" "${d#*=}"
done
for d in nginx agnhost; do
  check "$d runAsNonRoot, left unset since its pods run as root" "$(security_field "$d" runAsNonRoot)" ""
  check "$d seccomp profile" "$(security_field "$d" seccompProfile.type)" RuntimeDefault
  findings=$($K get harden hardening-demo -o jsonpath="{.status.workloads[?(@.name==\"$d\")].findings}")
  check "$d RunsAsRoot findings" "$(grep -c RunsAsRoot <<<"$findings" || true)" 1
done
check "deployments labeled hardened-by" "$($K -n hardening-demo get deployments -l the-police.io/hardened-by=hardening-demo -o name | wc -l | tr -d ' ')" 4

echo "=== hardening: undo takes back what the operator set"
$K patch harden hardening-demo --type=merge -p '{"spec":{"undo":true}}' >/dev/null
expect_reason harden/hardening-demo Reverted
for d in nginx nginx-unprivileged agnhost chatter; do
  $K -n hardening-demo rollout status "deployment/$d" --timeout=180s >/dev/null
done
check "chatter runAsNonRoot after the undo" "$(security_field chatter runAsNonRoot)" ""
check "nginx seccomp profile after the undo" "$(security_field nginx seccompProfile.type)" ""
check "deployments still labeled hardened-by" "$($K -n hardening-demo get deployments -l the-police.io/hardened-by -o name | wc -l | tr -d ' ')" 0

echo
if [ "$failures" -gt 0 ]; then
  echo "e2e: $failures mismatch(es)"
  exit 1
fi
echo "e2e: every check passed"
