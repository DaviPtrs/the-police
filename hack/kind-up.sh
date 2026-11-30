#!/usr/bin/env bash
# Creates the kind cluster and installs what kindnet does not provide: the ClusterNetworkPolicy CRD
# and the kube-network-policies agent that enforces it. Safe to run again on an existing cluster.
set -euo pipefail

CLUSTER=${CLUSTER:-the-police}
NODE_IMAGE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
# Always target the kind context explicitly, never whatever context happens to be current.
CONTEXT="kind-${CLUSTER}"
# make passes a pinned kind here; a kind on the PATH works too.
KIND=${KIND:-kind}

cd "$(dirname "$0")"

if ! $KIND get clusters | grep -qx "$CLUSTER"; then
  $KIND create cluster --name "$CLUSTER" --image "$NODE_IMAGE" --config kind-config.yaml
fi

kubectl --context "$CONTEXT" apply --server-side -f crds/
kubectl --context "$CONTEXT" apply -f kube-network-policies.yaml
kubectl --context "$CONTEXT" -n kube-system rollout status daemonset/kube-network-policies --timeout=180s
