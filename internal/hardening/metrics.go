package hardening

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
)

// The namespace label is workload_namespace: Prometheus already labels each scraped series with the
// namespace of the operator pod, and would rename ours to exported_namespace.
var (
	hardeningChanges = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "police_hardening_changes_total",
		Help: "Fields that applied hardening set on workloads, by namespace and field.",
	}, []string{"workload_namespace", "field"})

	// hardeningFindings shows the security debt hardening leaves, such as pods that run as root.
	hardeningFindings = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "police_hardening_findings",
		Help: "Issues the last run of a WorkloadHardening reported without changing them, by namespace and finding.",
	}, []string{"request", "workload_namespace", "finding"})

	// hardeningRollouts backs the alert that a hardening broke a workload.
	hardeningRollouts = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "police_hardening_rollouts",
		Help: "Rollouts started by the last apply of a WorkloadHardening that still run or that failed, by state.",
	}, []string{"request", "state"})
)

// Registered in the registry controller-runtime serves on /metrics, once, when the package loads.
func init() {
	metrics.Registry.MustRegister(hardeningChanges, hardeningFindings, hardeningRollouts)
}

// recordRollouts publishes the rollout counts of a request's status.
func recordRollouts(request string, summary v1alpha1.HardeningSummary) {
	hardeningRollouts.WithLabelValues(request, "rolling_out").Set(float64(summary.RollingOut))
	hardeningRollouts.WithLabelValues(request, "failed").Set(float64(summary.RolloutFailed))
}

// resetFindings clears the findings of a request, so a run counts them from zero.
func resetFindings(request string) {
	hardeningFindings.DeletePartialMatch(prometheus.Labels{"request": request})
}

// forgetRequest drops the series of a deleted WorkloadHardening, so they stop reporting it.
func forgetRequest(name string) {
	resetFindings(name)
	hardeningRollouts.DeletePartialMatch(prometheus.Labels{"request": name})
}
