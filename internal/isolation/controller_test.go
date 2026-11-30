package isolation

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	policyv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
	"github.com/DaviPtrs/the-police/internal/config"
)

const testPriority = 50

func TestReconcileCreatesPolicies(t *testing.T) {
	r := newReconciler(t, "creates", 2)
	iso := createIsolation(t, "creates", tenantSpec())

	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	expectPolicies(t, iso)
	expectReady(t, iso, metav1.ConditionTrue, v1alpha1.ReasonEnforced)
}

// The agent lets traffic through on a node where it is down, so the isolation must not claim to be
// enforced. The policies are still applied, so they take effect as soon as the agent is back.
func TestReconcileWaitsForEnforcer(t *testing.T) {
	r := newReconciler(t, "waits", 1)
	iso := createIsolation(t, "waits", tenantSpec())

	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	expectPolicies(t, iso)
	expectReady(t, iso, metav1.ConditionFalse, v1alpha1.ReasonEnforcerUnavailable)
}

// Deleting and recreating a policy would leave a moment with no isolation, so an edit must update
// the same objects.
func TestReconcileEditUpdatesInPlace(t *testing.T) {
	r := newReconciler(t, "edit", 2)
	iso := createIsolation(t, "edit", tenantSpec())
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}
	before := expectPolicies(t, iso)

	base := iso.DeepCopy()
	iso.Spec.B.PodSelector = labels("app", "worker")
	if err := k8sClient.Patch(t.Context(), iso, client.MergeFrom(base)); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	after := expectPolicies(t, iso)
	for i := range after {
		if after[i].UID != before[i].UID {
			t.Errorf("%s was recreated instead of updated in place", after[i].Name)
		}
	}
}

func TestReconcileDisabledDeletesPolicies(t *testing.T) {
	r := newReconciler(t, "disabled", 2)
	iso := createIsolation(t, "disabled", tenantSpec())
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	base := iso.DeepCopy()
	iso.Spec.Enabled = false
	if err := k8sClient.Patch(t.Context(), iso, client.MergeFrom(base)); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	expectNoPolicies(t, iso)
	expectReady(t, iso, metav1.ConditionFalse, v1alpha1.ReasonDisabled)
}

func TestReconcileProtectedNamespace(t *testing.T) {
	r := newReconciler(t, "protected", 2)
	r.Config.ProtectedNamespaces = []string{"tenant-b"}
	iso := createIsolation(t, "protected", tenantSpec())

	err := reconcileOnce(t, r, iso)

	if !errors.Is(err, reconcile.TerminalError(nil)) {
		t.Fatalf("Reconcile() error = %v, want a terminal error", err)
	}
	expectNoPolicies(t, iso)
	expectReady(t, iso, metav1.ConditionFalse, v1alpha1.ReasonProtectedNamespace)
}

// The controller watches its policies, so a policy deleted by hand comes back on the next reconcile.
func TestReconcileRestoresDeletedPolicy(t *testing.T) {
	r := newReconciler(t, "restores", 2)
	iso := createIsolation(t, "restores", tenantSpec())
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	policy := &policyv1beta1.ClusterNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: policyName(iso, "a")}}
	if err := k8sClient.Delete(t.Context(), policy); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	expectPolicies(t, iso)
}

// The CRD schema accepts both of these, so the operator must refuse them before writing any policy.
func TestReconcileRejectsInvalidSpec(t *testing.T) {
	identical := tenantSpec()
	identical.B = identical.A

	badSelector := tenantSpec()
	badSelector.A.PodSelector.MatchExpressions = []metav1.LabelSelectorRequirement{{Key: "tier", Operator: "Bogus"}}

	tests := []struct {
		name string
		spec v1alpha1.NetworkIsolationSpec
	}{
		{name: "identical-sides", spec: identical},
		{name: "invalid-selector", spec: badSelector},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := newReconciler(t, tt.name, 2)
			iso := createIsolation(t, tt.name, tt.spec)

			err := reconcileOnce(t, r, iso)

			if !errors.Is(err, reconcile.TerminalError(nil)) {
				t.Fatalf("Reconcile() error = %v, want a terminal error", err)
			}
			expectNoPolicies(t, iso)
			expectReady(t, iso, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec)
		})
	}
}

// newReconciler returns a Reconciler whose enforcer is a DaemonSet scheduled on two nodes, with the
// agent available on availableNodes of them.
func newReconciler(t *testing.T, name string, availableNodes int32) *Reconciler {
	t.Helper()
	match := map[string]string{"app": name}
	ds := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: name},
		Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: match},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: match},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "agent", Image: "agent"}}},
			},
		},
	}
	if err := k8sClient.Create(t.Context(), ds); err != nil {
		t.Fatal(err)
	}

	// envtest runs no DaemonSet controller, so the test writes the status that controller would.
	ds.Status = appsv1.DaemonSetStatus{
		ObservedGeneration:     ds.Generation,
		DesiredNumberScheduled: 2,
		UpdatedNumberScheduled: 2,
		NumberAvailable:        availableNodes,
	}
	if err := k8sClient.Status().Update(t.Context(), ds); err != nil {
		t.Fatal(err)
	}

	return &Reconciler{
		Client:   k8sClient,
		Config:   config.Config{Isolation: config.Isolation{Priority: testPriority}},
		Enforcer: client.ObjectKeyFromObject(ds),
	}
}

func tenantSpec() v1alpha1.NetworkIsolationSpec {
	return v1alpha1.NetworkIsolationSpec{
		A:       v1alpha1.WorkloadSelector{Namespace: "tenant-a", PodSelector: labels("app", "gateway")},
		B:       v1alpha1.WorkloadSelector{Namespace: "tenant-b", PodSelector: labels("app", "dashboard")},
		Enabled: true,
	}
}

func createIsolation(t *testing.T, name string, spec v1alpha1.NetworkIsolationSpec) *v1alpha1.NetworkIsolation {
	t.Helper()
	iso := &v1alpha1.NetworkIsolation{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec}
	if err := k8sClient.Create(t.Context(), iso); err != nil {
		t.Fatal(err)
	}
	return iso
}

// reconcileOnce runs the reconcile that the controller would run after a change to the isolation.
func reconcileOnce(t *testing.T, r *Reconciler, iso *v1alpha1.NetworkIsolation) error {
	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(iso)})
	return err
}

// expectPolicies checks that both policies exist, match the current spec and are controlled by the
// isolation, and returns them.
func expectPolicies(t *testing.T, iso *v1alpha1.NetworkIsolation) []policyv1beta1.ClusterNetworkPolicy {
	t.Helper()
	var policies []policyv1beta1.ClusterNetworkPolicy
	for _, want := range desiredPolicies(iso, testPriority) {
		var got policyv1beta1.ClusterNetworkPolicy
		if err := k8sClient.Get(t.Context(), client.ObjectKey{Name: want.Name}, &got); err != nil {
			t.Fatalf("getting %s: %v", want.Name, err)
		}
		if diff := cmp.Diff(want.Spec, got.Spec); diff != "" {
			t.Errorf("%s spec mismatch (-want +got):\n%s", want.Name, diff)
		}
		if !metav1.IsControlledBy(&got, iso) {
			t.Errorf("%s is not controlled by %s", want.Name, iso.Name)
		}
		policies = append(policies, got)
	}
	return policies
}

func expectNoPolicies(t *testing.T, iso *v1alpha1.NetworkIsolation) {
	t.Helper()
	for _, side := range []string{"a", "b"} {
		name := policyName(iso, side)
		err := k8sClient.Get(t.Context(), client.ObjectKey{Name: name}, &policyv1beta1.ClusterNetworkPolicy{})
		if !apierrors.IsNotFound(err) {
			t.Errorf("getting %s: error = %v, want NotFound", name, err)
		}
	}
}

// expectReady checks the Ready condition and that the status describes the current spec generation.
func expectReady(t *testing.T, iso *v1alpha1.NetworkIsolation, status metav1.ConditionStatus, reason string) {
	t.Helper()
	var got v1alpha1.NetworkIsolation
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(iso), &got); err != nil {
		t.Fatal(err)
	}

	ready := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
	if ready == nil || ready.Status != status || ready.Reason != reason {
		t.Errorf("Ready condition = %+v, want status %s and reason %s", ready, status, reason)
	}
	if got.Status.ObservedGeneration != got.Generation {
		t.Errorf("status.observedGeneration = %d, want %d", got.Status.ObservedGeneration, got.Generation)
	}
}
