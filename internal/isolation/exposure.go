package isolation

import (
	"context"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8slabels "k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
)

// nodePortExposure lists the NodePort and LoadBalancer Services that select pods of either side.
// Traffic through a node port reaches those pods from the node, with the node's address, so the
// policies, which match the other side's pods, do not apply to it. It looks at the pods running now:
// comparing the Service selector with the side's selector cannot tell whether they share a pod.
func (r *Reconciler) nodePortExposure(ctx context.Context, iso *v1alpha1.NetworkIsolation) ([]string, error) {
	var exposing []string
	for _, side := range []v1alpha1.WorkloadSelector{iso.Spec.A, iso.Spec.B} {
		selector, err := metav1.LabelSelectorAsSelector(&side.PodSelector)
		if err != nil {
			return nil, err
		}
		var pods corev1.PodList
		if err := r.List(ctx, &pods, client.InNamespace(side.Namespace), client.MatchingLabelsSelector{Selector: selector}); err != nil {
			return nil, fmt.Errorf("listing pods in namespace %s: %w", side.Namespace, err)
		}
		var services corev1.ServiceList
		if err := r.List(ctx, &services, client.InNamespace(side.Namespace)); err != nil {
			return nil, fmt.Errorf("listing services in namespace %s: %w", side.Namespace, err)
		}

		for _, service := range services.Items {
			opensNodePorts := service.Spec.Type == corev1.ServiceTypeNodePort || service.Spec.Type == corev1.ServiceTypeLoadBalancer
			// A Service without a selector has no pods of its own.
			if !opensNodePorts || len(service.Spec.Selector) == 0 {
				continue
			}
			serviceSelector := k8slabels.SelectorFromSet(service.Spec.Selector)
			if slices.ContainsFunc(pods.Items, func(pod corev1.Pod) bool { return serviceSelector.Matches(k8slabels.Set(pod.Labels)) }) {
				exposing = append(exposing, fmt.Sprintf("Service %s/%s (%s)", service.Namespace, service.Name, service.Spec.Type))
			}
		}
	}
	// Sorted, so the message does not change between reconciles, and once, when both sides share a
	// namespace.
	slices.Sort(exposing)
	return slices.Compact(exposing), nil
}

func setExposed(iso *v1alpha1.NetworkIsolation, exposing []string) {
	condition := metav1.Condition{
		Type:               v1alpha1.ConditionExposed,
		Status:             metav1.ConditionFalse,
		Reason:             v1alpha1.ReasonNoNodePortService,
		Message:            "no NodePort or LoadBalancer Service selects the isolated pods",
		ObservedGeneration: iso.Generation,
	}
	if len(exposing) > 0 {
		condition.Status = metav1.ConditionTrue
		condition.Reason = v1alpha1.ReasonNodePortService
		condition.Message = "the isolated pods are reachable through the node ports of " + strings.Join(exposing, ", ") +
			"; traffic through a node port comes from the node, which the isolation does not cover"
	}
	meta.SetStatusCondition(&iso.Status.Conditions, condition)
}

// isolationsIn queues the isolations with a side in the namespace of a Service that changed, so the
// Exposed condition follows Services created after the isolation.
func (r *Reconciler) isolationsIn(ctx context.Context, service client.Object) []reconcile.Request {
	var list v1alpha1.NetworkIsolationList
	if err := r.List(ctx, &list); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list NetworkIsolations after a Service change")
		return nil
	}
	var requests []reconcile.Request
	for _, iso := range list.Items {
		if iso.Spec.A.Namespace == service.GetNamespace() || iso.Spec.B.Namespace == service.GetNamespace() {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&iso)})
		}
	}
	return requests
}
