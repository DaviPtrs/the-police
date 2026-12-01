package isolation

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	policyv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
	"github.com/DaviPtrs/the-police/internal/config"
)

const testPriority = 50

// Basic behaviour: the expected path of each function.

func TestReconcileCreatesPolicies(t *testing.T) {
	r := newReconciler(t, "creates", 2)
	iso := createIsolation(t, "creates", tenantSpec())

	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	expectPolicies(t, iso)
	expectReady(t, iso, metav1.ConditionTrue, v1alpha1.ReasonEnforced)
	if got := metricValue(t, isolationReady.WithLabelValues(iso.Name)); got != 1 {
		t.Errorf("police_isolation_ready = %v, want 1", got)
	}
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

// A deleted isolation stops being reported, or its last value would look like a live one forever.
func TestReconcileForgetsDeletedIsolation(t *testing.T) {
	r := newReconciler(t, "forgets", 2)
	iso := createIsolation(t, "forgets", tenantSpec())
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	if err := k8sClient.Delete(t.Context(), iso); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}

	if isolationReady.DeleteLabelValues(iso.Name) {
		t.Error("police_isolation_ready still has a series for the deleted isolation")
	}
}

// Tricky cases: edges that are easy to get wrong. The comment above each test says why.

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
	if got := metricValue(t, isolationReady.WithLabelValues(iso.Name)); got != 0 {
		t.Errorf("police_isolation_ready = %v, want 0", got)
	}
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

// Turning an isolation off must restore the traffic it blocked: both policies go, and Ready says why.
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
	// Turned off on purpose: a series at 0 would page whoever alerts on isolations not in place.
	if isolationReady.DeleteLabelValues(iso.Name) {
		t.Error("police_isolation_ready still has a series for the disabled isolation")
	}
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

// The first reconcile of a spec generation evicts the pods that were already running. Their
// replacements start isolated, so they stay until a spec change starts a new eviction.
func TestReconcileEvictsOncePerGeneration(t *testing.T) {
	r := newReconciler(t, "evicts", 2)
	createNamespace(t, "evicts")
	spec := tenantSpec()
	spec.A.Namespace = "evicts"
	spec.A.EvictExistingPods = true
	iso := createIsolation(t, "evicts", spec)
	old := createRunningPod(t, "evicts", "old", map[string]string{"app": "gateway"})

	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}
	if podExists(t, old) {
		t.Error("the pod running before the isolation was not evicted")
	}

	replacement := createRunningPod(t, "evicts", "replacement", map[string]string{"app": "gateway"})
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}
	if !podExists(t, replacement) {
		t.Error("a second reconcile of the same generation evicted again")
	}

	base := iso.DeepCopy()
	iso.Spec.B.PodSelector = labels("app", "worker")
	if err := k8sClient.Patch(t.Context(), iso, client.MergeFrom(base)); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}
	if podExists(t, replacement) {
		t.Error("a new spec generation did not start a new eviction")
	}
	expectReady(t, iso, metav1.ConditionTrue, v1alpha1.ReasonEnforced)
	if got := metricValue(t, isolationEvictions.WithLabelValues(iso.Name)); got != 2 {
		t.Errorf("police_isolation_evictions_total = %v, want 2", got)
	}
}

// A PodDisruptionBudget can hold pods back. The isolation is not Ready until every pod that was
// running when the eviction started is gone, and the reconcile asks to be retried meanwhile.
func TestReconcileEvictionHeldByPDB(t *testing.T) {
	r := newReconciler(t, "held", 2)
	recorder := events.NewFakeRecorder(10)
	r.Recorder = recorder
	createNamespace(t, "held")
	spec := tenantSpec()
	spec.A.Namespace = "held"
	spec.A.EvictExistingPods = true
	iso := createIsolation(t, "held", spec)
	free := createRunningPod(t, "held", "free", map[string]string{"app": "gateway"})
	held := createRunningPod(t, "held", "held", map[string]string{"app": "gateway", "pdb": "on"})

	pdb := &policyv1.PodDisruptionBudget{
		ObjectMeta: metav1.ObjectMeta{Namespace: "held", Name: "held"},
		Spec: policyv1.PodDisruptionBudgetSpec{
			MaxUnavailable: ptr.To(intstr.FromInt32(0)),
			Selector:       &metav1.LabelSelector{MatchLabels: map[string]string{"pdb": "on"}},
		},
	}
	if err := k8sClient.Create(t.Context(), pdb); err != nil {
		t.Fatal(err)
	}
	// envtest runs no disruption controller, so the test writes its status: processed, no disruption
	// allowed. An unprocessed budget answers 429 with Retry-After: 10, which client-go retries ten times.
	pdb.Status = policyv1.PodDisruptionBudgetStatus{ObservedGeneration: pdb.Generation}
	if err := k8sClient.Status().Update(t.Context(), pdb); err != nil {
		t.Fatal(err)
	}

	request := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(iso)}
	result, err := r.Reconcile(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter != evictionRetryInterval {
		t.Errorf("RequeueAfter = %s, want %s", result.RequeueAfter, evictionRetryInterval)
	}
	if podExists(t, free) || !podExists(t, held) {
		t.Error("want the free pod evicted and the held pod still running")
	}
	expectReady(t, iso, metav1.ConditionFalse, v1alpha1.ReasonEvictionPending)
	select {
	case event := <-recorder.Events:
		if !strings.HasPrefix(event, corev1.EventTypeWarning) {
			t.Errorf("event = %q, want a Warning", event)
		}
	default:
		t.Error("no event recorded for the held pod")
	}

	if err := k8sClient.Delete(t.Context(), pdb); err != nil {
		t.Fatal(err)
	}
	result, err = r.Reconcile(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	if result.RequeueAfter != 0 {
		t.Errorf("RequeueAfter = %s after the last pod was evicted, want 0", result.RequeueAfter)
	}
	if podExists(t, held) {
		t.Error("the held pod was not evicted once the PodDisruptionBudget was gone")
	}
	expectReady(t, iso, metav1.ConditionTrue, v1alpha1.ReasonEnforced)
}

// Traffic through a node port reaches a pod from the node, not from the other side's pod, so the
// isolation cannot cover it. Exposed names each NodePort or LoadBalancer Service that selects
// isolated pods, and only those.
func TestReconcileWarnsAboutNodePorts(t *testing.T) {
	r := newReconciler(t, "nodeports", 2)
	createNamespace(t, "nodeports")
	spec := tenantSpec()
	spec.B.Namespace = "nodeports"
	iso := createIsolation(t, "nodeports", spec)
	createRunningPod(t, "nodeports", "dashboard", map[string]string{"app": "dashboard"})
	exposing := createService(t, "nodeports", "dashboard-nodeport", corev1.ServiceTypeNodePort, "dashboard")
	balancer := createService(t, "nodeports", "dashboard-lb", corev1.ServiceTypeLoadBalancer, "dashboard")
	createService(t, "nodeports", "dashboard-internal", corev1.ServiceTypeClusterIP, "dashboard")
	createService(t, "nodeports", "other-nodeport", corev1.ServiceTypeNodePort, "other")
	// With no selector, it sends to endpoints set by hand, not to the isolated pods.
	createService(t, "nodeports", "external-nodeport", corev1.ServiceTypeNodePort, "")

	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}
	exposed := exposedCondition(t, iso)
	want := "the isolated pods are reachable through the node ports of Service nodeports/dashboard-lb (LoadBalancer), " +
		"Service nodeports/dashboard-nodeport (NodePort); " +
		"traffic through a node port comes from the node, which the isolation does not cover"
	if exposed.Status != metav1.ConditionTrue || exposed.Message != want {
		t.Errorf("Exposed = %s %q, want True %q", exposed.Status, exposed.Message, want)
	}

	// Without the LoadBalancer, and as a ClusterIP Service, the other opens no node port any more.
	if err := k8sClient.Delete(t.Context(), balancer); err != nil {
		t.Fatal(err)
	}
	exposing.Spec.Type = corev1.ServiceTypeClusterIP
	exposing.Spec.Ports[0].NodePort = 0
	if err := k8sClient.Update(t.Context(), exposing); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}
	if exposed := exposedCondition(t, iso); exposed.Status != metav1.ConditionFalse {
		t.Errorf("Exposed = %s %q, want False", exposed.Status, exposed.Message)
	}

	// A disabled isolation isolates nothing, so it warns about nothing.
	base := iso.DeepCopy()
	iso.Spec.Enabled = false
	if err := k8sClient.Patch(t.Context(), iso, client.MergeFrom(base)); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, iso); err != nil {
		t.Fatal(err)
	}
	var disabled v1alpha1.NetworkIsolation
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(iso), &disabled); err != nil {
		t.Fatal(err)
	}
	if exposed := meta.FindStatusCondition(disabled.Status.Conditions, v1alpha1.ConditionExposed); exposed != nil {
		t.Errorf("Exposed = %+v on a disabled isolation, want none", exposed)
	}
}

// newReconciler returns a Reconciler whose enforcer is a DaemonSet scheduled on two nodes, with the
// agent available on availableNodes of them.
// A side in a namespace that does not exist, as after a typo, selects no pods. In an incident, an
// isolation that said Enforced then would hide that the traffic still flows.
func TestReconcileReportsMissingNamespace(t *testing.T) {
	r := newReconciler(t, "missing", 2)
	spec := tenantSpec()
	spec.B.Namespace = "tenat-b"
	iso := createIsolation(t, "missing", spec)

	result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(iso)})
	if err != nil {
		t.Fatal(err)
	}

	expectReady(t, iso, metav1.ConditionFalse, v1alpha1.ReasonNamespaceNotFound)
	if result.RequeueAfter != namespaceRetryInterval {
		t.Errorf("RequeueAfter = %v, want %v, to find the namespace once it is created", result.RequeueAfter, namespaceRetryInterval)
	}
}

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
		Recorder: events.NewFakeRecorder(10),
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

func createNamespace(t *testing.T, name string) {
	t.Helper()
	if err := k8sClient.Create(t.Context(), &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}); err != nil {
		t.Fatal(err)
	}
}

// createRunningPod creates a running pod controlled by a ReplicaSet. envtest runs no scheduler or
// kubelet, so the pod is never bound to a node and an eviction deletes it at once.
func createRunningPod(t *testing.T, namespace, name string, podLabels map[string]string) *corev1.Pod {
	t.Helper()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: namespace,
			Name:      name,
			Labels:    podLabels,
			OwnerReferences: []metav1.OwnerReference{
				{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "gateway", UID: "gateway", Controller: ptr.To(true)},
			},
		},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app"}}},
	}
	if err := k8sClient.Create(t.Context(), pod); err != nil {
		t.Fatal(err)
	}

	pod.Status.Phase = corev1.PodRunning
	if err := k8sClient.Status().Update(t.Context(), pod); err != nil {
		t.Fatal(err)
	}
	return pod
}

func podExists(t *testing.T, pod *corev1.Pod) bool {
	t.Helper()
	err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(pod), &corev1.Pod{})
	if err != nil && !apierrors.IsNotFound(err) {
		t.Fatal(err)
	}
	return err == nil
}

// metricValue reads the value of one gauge or counter series.
func metricValue(t *testing.T, m prometheus.Metric) float64 {
	t.Helper()
	var out dto.Metric
	if err := m.Write(&out); err != nil {
		t.Fatal(err)
	}
	if out.Gauge != nil {
		return out.Gauge.GetValue()
	}
	return out.Counter.GetValue()
}

// createService creates a Service that selects the pods labeled app=<app>, or none when app is "".
func createService(t *testing.T, namespace, name string, serviceType corev1.ServiceType, app string) *corev1.Service {
	t.Helper()
	service := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: corev1.ServiceSpec{
			Type:     serviceType,
			Selector: map[string]string{"app": app},
			Ports:    []corev1.ServicePort{{Port: 8080}},
		},
	}
	if app == "" {
		service.Spec.Selector = nil
	}
	if err := k8sClient.Create(t.Context(), service); err != nil {
		t.Fatal(err)
	}
	return service
}

func exposedCondition(t *testing.T, iso *v1alpha1.NetworkIsolation) *metav1.Condition {
	t.Helper()
	var got v1alpha1.NetworkIsolation
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(iso), &got); err != nil {
		t.Fatal(err)
	}
	exposed := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionExposed)
	if exposed == nil {
		t.Fatal("the isolation has no Exposed condition")
	}
	return exposed
}
