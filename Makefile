CONTROLLER_GEN = go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0

.PHONY: generate
generate:
	$(CONTROLLER_GEN) object paths=./api/...
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:dir=charts/the-police/crds

.PHONY: test
test:
	go vet ./...
	@test -z "$$(gofmt -l .)" || { gofmt -l .; echo "files above are not gofmt-ed"; exit 1; }
	go test ./...

.PHONY: kind-up
kind-up:
	./hack/kind-up.sh
