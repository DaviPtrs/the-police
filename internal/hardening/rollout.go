package hardening

import (
	"time"

	appsv1 "k8s.io/api/apps/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// rolloutPollInterval is how often a rollout is checked while it runs.
	rolloutPollInterval = 10 * time.Second
	// rolloutDeadline ends the tracking. It matches a Deployment's default progress deadline, and
	// bounds what has none: a StatefulSet, a DaemonSet or a paused Deployment.
	rolloutDeadline = 10 * time.Minute
)

// rolloutStatus is how far the rollout that an apply started got.
type rolloutStatus string

const (
	rolloutProgressing rolloutStatus = "Progressing"
	rolloutRolledOut   rolloutStatus = "RolledOut"
	// rolloutFailed means the rollout passed its progress deadline, or did not finish in time.
	rolloutFailed rolloutStatus = "Failed"
)

// rolloutState says how far the rollout of a workload got since appliedAt.
func rolloutState(obj client.Object, appliedAt, now time.Time) rolloutStatus {
	switch {
	case rolledOut(obj):
		return rolloutRolledOut
	case progressDeadlineExceeded(obj), now.Sub(appliedAt) > rolloutDeadline:
		return rolloutFailed
	default:
		return rolloutProgressing
	}
}

// rolledOut reports whether every pod of the workload runs its current template and is available,
// with the checks of kubectl rollout status (k8s.io/kubectl/pkg/polymorphichelpers/rollout_status.go).
func rolledOut(obj client.Object) bool {
	switch w := obj.(type) {
	case *appsv1.Deployment:
		s := w.Status
		return s.ObservedGeneration >= w.Generation &&
			s.UpdatedReplicas >= ptr.Deref(w.Spec.Replicas, 1) &&
			s.Replicas <= s.UpdatedReplicas &&
			s.AvailableReplicas >= s.UpdatedReplicas
	case *appsv1.StatefulSet:
		s := w.Status
		replicas := ptr.Deref(w.Spec.Replicas, 1)
		if s.ObservedGeneration < w.Generation || s.ReadyReplicas < replicas {
			return false
		}
		// With a partition, only the pods at or above it take the new template.
		if update := w.Spec.UpdateStrategy.RollingUpdate; update != nil {
			return s.UpdatedReplicas >= replicas-ptr.Deref(update.Partition, 0)
		}
		return s.UpdateRevision == s.CurrentRevision
	case *appsv1.DaemonSet:
		s := w.Status
		return s.ObservedGeneration >= w.Generation &&
			s.UpdatedNumberScheduled >= s.DesiredNumberScheduled &&
			s.NumberAvailable >= s.DesiredNumberScheduled
	default:
		return false
	}
}

// progressDeadlineExceeded reports whether a Deployment passed its own progress deadline for its
// current template. A condition left over from before the apply does not count.
func progressDeadlineExceeded(obj client.Object) bool {
	d, ok := obj.(*appsv1.Deployment)
	if !ok || d.Status.ObservedGeneration < d.Generation {
		return false
	}
	for _, c := range d.Status.Conditions {
		if c.Type == appsv1.DeploymentProgressing && c.Reason == "ProgressDeadlineExceeded" {
			return true
		}
	}
	return false
}
