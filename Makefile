CONTROLLER_GEN = go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0
SETUP_ENVTEST = go run sigs.k8s.io/controller-runtime/tools/setup-envtest@v0.25.3
GOLANGCI_LINT = go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
ACTIONLINT = go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
# zizmor 1.33.1, pinned by digest. It only gets .github, read-only, with no network.
ZIZMOR = ghcr.io/zizmorcore/zizmor@sha256:ecd3ffe6158de1322e05a044ed43749bee12b1dccb7e1a7859bc6ac4b2a1c516
ENVTEST_K8S_VERSION = 1.37.0
IMAGE = the-police/operator:dev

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
	docker run --rm --network none -v "$(CURDIR)/.github:/repo/.github:ro" $(ZIZMOR) --offline /repo

.PHONY: kind-up
kind-up:
	./hack/kind-up.sh

.PHONY: build
build:
	docker build -t $(IMAGE) .

.PHONY: load
load: build
	kind load docker-image $(IMAGE) --name the-police
