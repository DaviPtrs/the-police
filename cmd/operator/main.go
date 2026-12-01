// Command operator runs the the-police controllers.
package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	policyv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
	"github.com/DaviPtrs/the-police/internal/config"
	"github.com/DaviPtrs/the-police/internal/hardening"
	"github.com/DaviPtrs/the-police/internal/isolation"
)

// options are the command line flags. Logging has its own flags, such as --zap-log-level=debug.
type options struct {
	configPath  string
	metricsPort string
	probePort   string
}

func main() {
	var opts options
	flag.StringVar(&opts.configPath, "config", "/etc/the-police/config.yaml", "Path to the operator config file.")
	flag.StringVar(&opts.metricsPort, "metrics-port", envOrDefault("METRICS_PORT", "8080"),
		"Port of the /metrics endpoint. Overrides the METRICS_PORT environment variable.")
	flag.StringVar(&opts.probePort, "health-probe-port", envOrDefault("HEALTH_PROBE_PORT", "8081"),
		"Port of the /healthz and /readyz endpoints. Overrides the HEALTH_PROBE_PORT environment variable.")
	logOptions := zap.Options{}
	logOptions.BindFlags(flag.CommandLine)
	flag.Parse()
	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&logOptions)))

	if err := run(opts); err != nil {
		ctrl.Log.Error(err, "Operator stopped")
		os.Exit(1)
	}
}

// envOrDefault returns the environment variable when it is set. It only provides a flag's default,
// so a flag given on the command line still wins.
func envOrDefault(name, defaultValue string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return defaultValue
}

// listenAddress turns a port into an address on every interface: the kubelet probes the pod IP and
// Prometheus scrapes it, so nothing else works inside a pod. Port 0 is refused because Go would pick
// a random port, and the probes would fail with no clear cause.
func listenAddress(port string) (string, error) {
	number, err := strconv.Atoi(port)
	if err != nil || number < 1 || number > 65535 {
		return "", fmt.Errorf("%q is not a port between 1 and 65535", port)
	}
	return fmt.Sprintf(":%d", number), nil
}

// run starts the controllers and blocks until the process receives SIGTERM or SIGINT.
func run(opts options) error {
	cfg, err := config.Load(opts.configPath)
	if err != nil {
		return err
	}
	metricsAddress, err := listenAddress(opts.metricsPort)
	if err != nil {
		return fmt.Errorf("metrics port: %w", err)
	}
	probeAddress, err := listenAddress(opts.probePort)
	if err != nil {
		return fmt.Errorf("health probe port: %w", err)
	}

	namespace := os.Getenv("POD_NAMESPACE")
	if namespace == "" {
		return errors.New("POD_NAMESPACE is not set, the chart sets it to the operator's namespace")
	}
	// The operator never acts on its own namespace, whatever the config says.
	cfg.ProtectedNamespaces = append(cfg.ProtectedNamespaces, namespace)

	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(v1alpha1.AddToScheme(scheme))
	utilruntime.Must(policyv1beta1.Install(scheme))

	restConfig, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("loading the cluster config: %w", err)
	}
	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: metricsAddress},
		HealthProbeBindAddress: probeAddress,
		// The cache holds every pod in the cluster, and managed fields are about a quarter of a pod.
		// Nothing reads them from the cache: hardening reads workloads straight from the API server.
		Cache: cache.Options{DefaultTransform: cache.TransformStripManagedFields()},
		// Only the replica holding the lease reconciles. Releasing it on shutdown lets the next pod
		// take over at once instead of waiting for the lease to expire.
		LeaderElection:                true,
		LeaderElectionID:              "the-police",
		LeaderElectionNamespace:       namespace,
		LeaderElectionReleaseOnCancel: true,
	})
	if err != nil {
		return fmt.Errorf("creating the manager: %w", err)
	}

	isolationReconciler := &isolation.Reconciler{
		Client:   mgr.GetClient(),
		Config:   cfg,
		Recorder: mgr.GetEventRecorder("the-police"),
		Enforcer: types.NamespacedName{Namespace: cfg.Isolation.Enforcer.Namespace, Name: cfg.Isolation.Enforcer.Name},
	}
	if err := isolationReconciler.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("setting up the NetworkIsolation controller: %w", err)
	}

	hardeningReconciler := &hardening.Reconciler{
		Client: mgr.GetClient(),
		Reader: mgr.GetAPIReader(),
		Config: cfg,
	}
	if err := hardeningReconciler.SetupWithManager(mgr); err != nil {
		return fmt.Errorf("setting up the WorkloadHardening controller: %w", err)
	}

	// Liveness only asks whether the process answers: a restart would not make a cache sync faster.
	if err := mgr.AddHealthzCheck("ping", healthz.Ping); err != nil {
		return fmt.Errorf("adding the liveness check: %w", err)
	}
	// Ready once the caches hold the cluster state. Holding the lease is not required: a new pod
	// could never become ready while the old one leads, and a rollout would stall.
	if err := mgr.AddReadyzCheck("informers", func(req *http.Request) error {
		if !mgr.GetCache().WaitForCacheSync(req.Context()) {
			return errors.New("the informer caches have not synced")
		}
		return nil
	}); err != nil {
		return fmt.Errorf("adding the readiness check: %w", err)
	}

	ctrl.Log.Info("Starting the operator", "namespace", namespace, "protectedNamespaces", cfg.ProtectedNamespaces,
		"isolationPriority", cfg.Isolation.Priority, "enforcer", isolationReconciler.Enforcer,
		"hardeningDefaultRequests", cfg.Hardening.DefaultRequests,
		"metricsAddress", metricsAddress, "probeAddress", probeAddress)
	return mgr.Start(ctrl.SetupSignalHandler())
}
