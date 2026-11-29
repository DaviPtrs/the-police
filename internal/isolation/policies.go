// Package isolation implements the NetworkIsolation controller.
package isolation

import (
	"fmt"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	policyv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
)

// desiredPolicies returns the two ClusterNetworkPolicies that deny all traffic between the sides of
// a request, one with each side as the subject.
func desiredPolicies(iso *v1alpha1.NetworkIsolation, priority int32) []*policyv1beta1.ClusterNetworkPolicy {
	return []*policyv1beta1.ClusterNetworkPolicy{
		policyFor(iso, "a", iso.Spec.A, iso.Spec.B, priority),
		policyFor(iso, "b", iso.Spec.B, iso.Spec.A, priority),
	}
}

// policyFor denies the subject's pods any traffic to or from the peer's pods. It adds no allow rule,
// so every other flow keeps the decision it had before.
func policyFor(iso *v1alpha1.NetworkIsolation, side string, subject, peer v1alpha1.WorkloadSelector, priority int32) *policyv1beta1.ClusterNetworkPolicy {
	return &policyv1beta1.ClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: policyName(iso, side),
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "the-police",
				"the-police.io/isolation":      iso.Name,
			},
			OwnerReferences: []metav1.OwnerReference{
				*metav1.NewControllerRef(iso, v1alpha1.SchemeGroupVersion.WithKind("NetworkIsolation")),
			},
		},
		Spec: policyv1beta1.ClusterNetworkPolicySpec{
			Tier:     policyv1beta1.AdminTier,
			Priority: priority,
			Subject:  policyv1beta1.ClusterNetworkPolicySubject{Pods: podsOf(subject)},
			Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
				Name:   "deny-from-peer",
				Action: policyv1beta1.ClusterNetworkPolicyRuleActionDeny,
				From:   []policyv1beta1.ClusterNetworkPolicyIngressPeer{{Pods: podsOf(peer)}},
			}},
			Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
				Name:   "deny-to-peer",
				Action: policyv1beta1.ClusterNetworkPolicyRuleActionDeny,
				To:     []policyv1beta1.ClusterNetworkPolicyEgressPeer{{Pods: podsOf(peer)}},
			}},
		},
	}
}

// podsOf selects a workload's pods: its namespace by name, then its pod selector within it.
func podsOf(w v1alpha1.WorkloadSelector) *policyv1beta1.NamespacedPod {
	return &policyv1beta1.NamespacedPod{
		NamespaceSelector: metav1.LabelSelector{
			MatchLabels: map[string]string{corev1.LabelMetadataName: w.Namespace},
		},
		PodSelector: *w.PodSelector.DeepCopy(),
	}
}

func policyName(iso *v1alpha1.NetworkIsolation, side string) string {
	return fmt.Sprintf("the-police-%s-%s", iso.Name, side)
}
