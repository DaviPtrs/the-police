// Package testenv runs a real kube-apiserver and etcd for tests, with the project CRDs and the
// ClusterNetworkPolicy CRD installed. It runs no controllers: there is no garbage collector, no
// ReplicaSet controller and no kubelet, so tests create pods and write workload status themselves.
package testenv

import (
	"fmt"
	"os"
	"path/filepath"

	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// Start launches the API server and returns its client config and a function that stops it.
// The CRD paths are relative to a package two levels below the repository root, such as
// internal/isolation or api/v1alpha1, which is where every caller lives.
func Start() (*rest.Config, func(), error) {
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{
			filepath.Join("..", "..", "charts", "the-police", "crds"),
			filepath.Join("..", "..", "hack", "crds"),
		},
		ErrorIfCRDPathMissing: true,
	}

	cfg, err := env.Start()
	if err != nil {
		return nil, nil, fmt.Errorf("starting envtest, run the tests with make test: %w", err)
	}

	stop := func() {
		if err := env.Stop(); err != nil {
			fmt.Fprintf(os.Stderr, "stopping envtest: %v\n", err)
		}
	}
	return cfg, stop, nil
}
