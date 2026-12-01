package isolation

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

var (
	// isolationReady backs the alert that an isolation stays not enforced, so the containment it
	// asks for is not in place.
	isolationReady = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "police_isolation_ready",
		Help: "1 while the NetworkIsolation is enforced, 0 otherwise.",
	}, []string{"isolation"})

	isolationEvictions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "police_isolation_evictions_total",
		Help: "Pods evicted to cut the connections they had open, by NetworkIsolation.",
	}, []string{"isolation"})
)

// Registered in the registry controller-runtime serves on /metrics, once, when the package loads.
func init() {
	metrics.Registry.MustRegister(isolationReady, isolationEvictions)
}

// forgetIsolation drops the series of a deleted isolation, so they stop reporting it.
func forgetIsolation(name string) {
	isolationReady.DeleteLabelValues(name)
	isolationEvictions.DeleteLabelValues(name)
}
