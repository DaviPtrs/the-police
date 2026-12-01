package isolation

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	policyv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
)

func labels(key, value string) metav1.LabelSelector {
	return metav1.LabelSelector{MatchLabels: map[string]string{key: value}}
}

// Basic behaviour: the expected path of each function.

func TestDesiredPolicies(t *testing.T) {
	iso := &v1alpha1.NetworkIsolation{
		ObjectMeta: metav1.ObjectMeta{Name: "incident-42", UID: "uid-42"},
		Spec: v1alpha1.NetworkIsolationSpec{
			A: v1alpha1.WorkloadSelector{Namespace: "tenant-a", PodSelector: labels("app", "gateway")},
			B: v1alpha1.WorkloadSelector{Namespace: "tenant-b", PodSelector: labels("app", "dashboard")},
		},
	}
	gateway := &policyv1beta1.NamespacedPod{
		NamespaceSelector: labels("kubernetes.io/metadata.name", "tenant-a"),
		PodSelector:       labels("app", "gateway"),
	}
	dashboard := &policyv1beta1.NamespacedPod{
		NamespaceSelector: labels("kubernetes.io/metadata.name", "tenant-b"),
		PodSelector:       labels("app", "dashboard"),
	}
	isTrue := true

	policies := desiredPolicies(iso, 10)

	wantA := &policyv1beta1.ClusterNetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{
			Name: "the-police-incident-42-a",
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "the-police",
				"the-police.io/isolation":      "incident-42",
			},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion:         "the-police.io/v1alpha1",
				Kind:               "NetworkIsolation",
				Name:               "incident-42",
				UID:                "uid-42",
				Controller:         &isTrue,
				BlockOwnerDeletion: &isTrue,
			}},
		},
		Spec: policyv1beta1.ClusterNetworkPolicySpec{
			Tier:     policyv1beta1.AdminTier,
			Priority: 10,
			Subject:  policyv1beta1.ClusterNetworkPolicySubject{Pods: gateway},
			Ingress: []policyv1beta1.ClusterNetworkPolicyIngressRule{{
				Name:   "deny-from-peer",
				Action: policyv1beta1.ClusterNetworkPolicyRuleActionDeny,
				From:   []policyv1beta1.ClusterNetworkPolicyIngressPeer{{Pods: dashboard}},
			}},
			Egress: []policyv1beta1.ClusterNetworkPolicyEgressRule{{
				Name:   "deny-to-peer",
				Action: policyv1beta1.ClusterNetworkPolicyRuleActionDeny,
				To:     []policyv1beta1.ClusterNetworkPolicyEgressPeer{{Pods: dashboard}},
			}},
		},
	}
	if diff := cmp.Diff(wantA, policies[0]); diff != "" {
		t.Errorf("policy a mismatch (-want +got):\n%s", diff)
	}

	b := policies[1]
	if b.Name != "the-police-incident-42-b" {
		t.Errorf("policy b name = %q, want the-police-incident-42-b", b.Name)
	}
	if diff := cmp.Diff(dashboard, b.Spec.Subject.Pods); diff != "" {
		t.Errorf("policy b subject mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(gateway, b.Spec.Ingress[0].From[0].Pods); diff != "" {
		t.Errorf("policy b ingress peer mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(gateway, b.Spec.Egress[0].To[0].Pods); diff != "" {
		t.Errorf("policy b egress peer mismatch (-want +got):\n%s", diff)
	}
}

func TestPodsOf(t *testing.T) {
	tests := []struct {
		name     string
		workload v1alpha1.WorkloadSelector
		want     *policyv1beta1.NamespacedPod
	}{
		{
			name:     "match labels are kept",
			workload: v1alpha1.WorkloadSelector{Namespace: "tenant-a", PodSelector: labels("app", "gateway")},
			want: &policyv1beta1.NamespacedPod{
				NamespaceSelector: labels("kubernetes.io/metadata.name", "tenant-a"),
				PodSelector:       labels("app", "gateway"),
			},
		},
		{
			name:     "empty pod selector selects the whole namespace",
			workload: v1alpha1.WorkloadSelector{Namespace: "tenant-a", PodSelector: metav1.LabelSelector{}},
			want: &policyv1beta1.NamespacedPod{
				NamespaceSelector: labels("kubernetes.io/metadata.name", "tenant-a"),
				PodSelector:       metav1.LabelSelector{},
			},
		},
		{
			name: "match expressions are kept",
			workload: v1alpha1.WorkloadSelector{Namespace: "tenant-b", PodSelector: metav1.LabelSelector{
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{Key: "app", Operator: metav1.LabelSelectorOpIn, Values: []string{"dashboard", "api"}},
				},
			}},
			want: &policyv1beta1.NamespacedPod{
				NamespaceSelector: labels("kubernetes.io/metadata.name", "tenant-b"),
				PodSelector: metav1.LabelSelector{
					MatchExpressions: []metav1.LabelSelectorRequirement{
						{Key: "app", Operator: metav1.LabelSelectorOpIn, Values: []string{"dashboard", "api"}},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, podsOf(tt.workload)); diff != "" {
				t.Errorf("podsOf() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// Tricky cases: edges that are easy to get wrong. The comment above each test says why.

// The policy gets its own copy of the selector. Sharing the request's maps would let a change to
// the policy, such as the mutate function of CreateOrUpdate, change the cached request too.
func TestPodsOfDoesNotShareTheRequestSelector(t *testing.T) {
	workload := v1alpha1.WorkloadSelector{Namespace: "tenant-a", PodSelector: labels("app", "gateway")}

	pods := podsOf(workload)
	pods.PodSelector.MatchLabels["app"] = "changed"

	if got := workload.PodSelector.MatchLabels["app"]; got != "gateway" {
		t.Errorf("changing the policy changed the request selector to %q", got)
	}
}
