package isolation

import (
	"context"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
)

// evictionRetryInterval is how long a reconcile waits before retrying pods a PodDisruptionBudget held back.
const evictionRetryInterval = 30 * time.Second

// evictIfRequested evicts, on each side that asks for it, the pods that were running when the
// current spec took effect, so connections opened before the isolation are dropped. It returns how
// many pods a PodDisruptionBudget still holds back.
func (r *Reconciler) evictIfRequested(ctx context.Context, iso *v1alpha1.NetworkIsolation) (int, error) {
	if !iso.Spec.A.EvictExistingPods && !iso.Spec.B.EvictExistingPods {
		return 0, nil
	}

	eviction := iso.Status.Eviction
	if eviction == nil || eviction.Generation != iso.Generation {
		// Truncated to the second, as the API stores it, so the first try and the retries use the same cutoff.
		eviction = &v1alpha1.EvictionStatus{Generation: iso.Generation, StartedAt: metav1.Now().Rfc3339Copy()}
		iso.Status.Eviction = eviction
	}
	if eviction.CompletedAt != nil {
		return 0, nil
	}

	held := 0
	for _, side := range []v1alpha1.WorkloadSelector{iso.Spec.A, iso.Spec.B} {
		if !side.EvictExistingPods {
			continue
		}
		sideHeld, err := r.evictSide(ctx, iso, side, eviction.StartedAt.Time)
		if err != nil {
			return 0, err
		}
		held += sideHeld
	}

	if held == 0 {
		now := metav1.Now()
		eviction.CompletedAt = &now
	}
	return held, nil
}

// evictSide evicts the side's pods created up to the cutoff and returns how many a
// PodDisruptionBudget held back.
func (r *Reconciler) evictSide(ctx context.Context, iso *v1alpha1.NetworkIsolation, side v1alpha1.WorkloadSelector, cutoff time.Time) (int, error) {
	selector, err := metav1.LabelSelectorAsSelector(&side.PodSelector)
	if err != nil {
		return 0, fmt.Errorf("parsing the pod selector for namespace %s: %w", side.Namespace, err)
	}
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(side.Namespace), client.MatchingLabelsSelector{Selector: selector}); err != nil {
		return 0, fmt.Errorf("listing pods in namespace %s: %w", side.Namespace, err)
	}

	evict, skipped := podsToEvict(pods.Items, cutoff)
	var evicted, held []string
	for _, pod := range evict {
		err := r.SubResource("eviction").Create(ctx, &pod, &policyv1.Eviction{})
		switch {
		case err == nil:
			evicted = append(evicted, pod.Name)
		case apierrors.IsTooManyRequests(err):
			held = append(held, pod.Name)
		case apierrors.IsNotFound(err):
			// Already deleted.
		default:
			return 0, fmt.Errorf("evicting pod %s/%s: %w", side.Namespace, pod.Name, err)
		}
	}

	isolationEvictions.WithLabelValues(iso.Name).Add(float64(len(evicted)))
	if len(evicted)+len(held)+len(skipped) > 0 {
		log.FromContext(ctx).Info("Evicted pods", "podNamespace", side.Namespace, "evicted", evicted, "held", held, "skipped", skipped)

		eventType := corev1.EventTypeNormal
		if len(held) > 0 || len(skipped) > 0 {
			eventType = corev1.EventTypeWarning
		}
		// Counts only: the API rejects an event note over 1024 characters, and the log has the names.
		r.Recorder.Eventf(iso, nil, eventType, "Evicted", "Evict",
			"namespace %s: %d pods evicted, %d held back by a PodDisruptionBudget, %d left running because no known controller recreates them",
			side.Namespace, len(evicted), len(held), len(skipped))
	}
	return len(held), nil
}

// podsToEvict picks the pods to evict among a side's pods. A pod that is not running holds no
// connection, a terminating pod is already going away, and a pod created after the cutoff started
// under the isolation. A pod that no known controller would recreate stays running and is named in
// skipped.
func podsToEvict(pods []corev1.Pod, cutoff time.Time) (evict []corev1.Pod, skipped []string) {
	for _, pod := range pods {
		if pod.Status.Phase != corev1.PodRunning || !pod.DeletionTimestamp.IsZero() || pod.CreationTimestamp.After(cutoff) {
			continue
		}
		if recreatedByController(&pod) {
			evict = append(evict, pod)
		} else {
			skipped = append(skipped, pod.Name)
		}
	}
	return evict, skipped
}

// recreatedByController reports whether the pod's controller replaces the pods it loses.
func recreatedByController(pod *corev1.Pod) bool {
	owner := metav1.GetControllerOf(pod)
	if owner == nil {
		return false
	}
	switch schema.FromAPIVersionAndKind(owner.APIVersion, owner.Kind).GroupKind() {
	case schema.GroupKind{Group: "apps", Kind: "ReplicaSet"},
		schema.GroupKind{Group: "apps", Kind: "StatefulSet"},
		schema.GroupKind{Group: "apps", Kind: "DaemonSet"},
		schema.GroupKind{Group: "batch", Kind: "Job"}:
		return true
	}
	return false
}
