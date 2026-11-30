CONTROLLER_GEN = go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0
SETUP_ENVTEST = go run sigs.k8s.io/controller-runtime/tools/setup-envtest@v0.25.3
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

.PHONY: kind-up
kind-up:
	./hack/kind-up.sh

.PHONY: build
build:
	docker build -t $(IMAGE) .

.PHONY: load
load: build
	kind load docker-image $(IMAGE) --name the-police
