CONTROLLER_GEN = go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0
SETUP_ENVTEST = go run sigs.k8s.io/controller-runtime/tools/setup-envtest@v0.25.3
GOLANGCI_LINT = go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
ACTIONLINT = go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
HELM = go run helm.sh/helm/v4/cmd/helm@v4.3.2
KIND = go run sigs.k8s.io/kind@v0.33.0
# shellcheck v0.11.0, pinned by digest. It only gets hack/, read-only, with no network.
SHELLCHECK = koalaman/shellcheck@sha256:61862eba1fcf09a484ebcc6feea46f1782532571a34ed51fedf90dd25f925a8d
# zizmor 1.33.1, pinned by digest. It only gets .github, read-only, with no network.
ZIZMOR = ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516
GOVULNCHECK = go run golang.org/x/vuln/cmd/govulncheck@v1.10.0
# gitleaks v8.30.1 and grype v0.122.1, pinned by digest.
GITLEAKS = zricethezav/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f
GRYPE = anchore/grype@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c
# trivy 0.76.2, pinned by digest: an immutable release, published long after the compromised 0.69.4-0.69.6.
TRIVY = ghcr.io/aquasecurity/trivy@sha256:8f6bb947dbc528902e11f2f5be52f7b519f6a39d5d148f41166f2040499768fb
ENVTEST_K8S_VERSION = 1.37.0
IMAGE = the-police/operator:dev
CHATTER_IMAGE = the-police/chatter:dev
NAMESPACE = the-police-station
# Every command that touches a cluster names this context, so a missing .env fails instead of
# reaching whatever cluster is current.
KIND_CONTEXT = kind-the-police

.PHONY: generate
generate:
	$(CONTROLLER_GEN) object paths=./api/...
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:dir=charts/the-police/crds
	$(CONTROLLER_GEN) rbac:roleName=the-police paths=./internal/... output:rbac:dir=charts/the-police/templates

.PHONY: test
test:
	go vet ./...
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "files above are not gofmt-ed"; exit 1; }
	KUBEBUILDER_ASSETS="$$($(SETUP_ENVTEST) use $(ENVTEST_K8S_VERSION) -p path)" go test ./...

.PHONY: lint
lint:
	$(GOLANGCI_LINT) run
	$(ACTIONLINT)
	$(HELM) lint --strict charts/the-police
	docker run --rm --network none -v "$(CURDIR)/.github:/repo/.github:ro" $(ZIZMOR) --offline /repo
	docker run --rm --network none -v "$(CURDIR)/hack:/hack:ro" -w /hack $(SHELLCHECK) $(notdir $(wildcard hack/*.sh))

# gitleaks and trivy config read the repo with no network; safe.directory is needed because the
# mounted repo belongs to another user. Offline, trivy config uses the checks built into its pinned
# version and logs that it falls back to them. The agent manifest is skipped: it is upstream, and
# hostNetwork and privileged are what it needs to program each node. The hardening targets are
# skipped too: they are insecure on purpose, as what the hardening demo fixes.
.PHONY: security
security: build
	go mod verify
	$(GOVULNCHECK) ./...
	docker run --rm --network none -v "$(CURDIR):/repo:ro" \
		-e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/repo \
		$(GITLEAKS) git /repo --redact --no-banner
	docker run --rm --network none -v "$(CURDIR):/repo:ro" $(TRIVY) config --skip-check-update \
		--skip-files hack/kube-network-policies.yaml --skip-files examples/hardening-targets.yaml \
		--exit-code 1 --severity HIGH,CRITICAL /repo
	./hack/scan-image.sh $(IMAGE) $(GRYPE) $(TRIVY)
	./hack/scan-image.sh $(CHATTER_IMAGE) $(GRYPE) $(TRIVY)

.PHONY: kind-up
kind-up:
	KIND="$(KIND)" ./hack/kind-up.sh

.PHONY: build
build:
	docker build -t $(IMAGE) .
	docker build -t $(CHATTER_IMAGE) --build-arg CMD=chatter .

.PHONY: load
load: build
	$(KIND) load docker-image $(IMAGE) $(CHATTER_IMAGE) --name the-police

# Helm installs the CRDs in crds/ only on the first install, so deploy applies them itself. The
# namespace enforces the restricted Pod Security Standard, which the operator pod meets. The image
# tag never changes, so the restart makes the pod pick up the image just loaded.
.PHONY: deploy
deploy: load
	kubectl --context $(KIND_CONTEXT) apply --server-side --force-conflicts -f charts/the-police/crds/
	kubectl --context $(KIND_CONTEXT) create namespace $(NAMESPACE) --dry-run=client -o yaml | kubectl --context $(KIND_CONTEXT) apply -f -
	kubectl --context $(KIND_CONTEXT) label namespace $(NAMESPACE) pod-security.kubernetes.io/enforce=restricted --overwrite
	$(HELM) upgrade --install the-police charts/the-police --kube-context $(KIND_CONTEXT) --namespace $(NAMESPACE) --wait --timeout 3m
	kubectl --context $(KIND_CONTEXT) --namespace $(NAMESPACE) rollout restart deployment/the-police
	kubectl --context $(KIND_CONTEXT) --namespace $(NAMESPACE) rollout status deployment/the-police --timeout 3m

.PHONY: e2e
e2e: deploy
	./hack/e2e.sh
