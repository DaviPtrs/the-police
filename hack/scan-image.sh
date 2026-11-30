#!/usr/bin/env bash
# Scans an image with grype and trivy, which use different vulnerability databases. The scanners get
# only a tarball of the image, never the repo or the docker socket. Each run writes a new tarball
# name: colima's file sharing can hand a container a stale copy of a file replaced at the same path.
# Usage: scan-image.sh <image> <grype image> <trivy image>
set -euo pipefail
image=$1
grype=$2
trivy=$3

dir="$(pwd)/.scan"
tarball="image-$(date +%s).tar"
mkdir -p "$dir"
trap 'rm -f "$dir/$tarball"' EXIT

docker save "$image" -o "$dir/$tarball"
docker run --rm -v "$dir:/scan:ro" "$grype" "docker-archive:/scan/$tarball" --fail-on high
docker run --rm -v "$dir:/scan:ro" "$trivy" image --input "/scan/$tarball" --exit-code 1 --severity HIGH,CRITICAL
