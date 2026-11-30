package hardening

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
	"github.com/DaviPtrs/the-police/internal/config"
)

// A preview reports what it would change and leaves the workload exactly as it was.
func TestReconcileDryRunChangesNothing(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "preview")
	deployment := newDeployment("preview", "web", corev1.Container{Name: "app", Image: "app"})
	create(t, deployment)
	wh := createHardening(t, "preview", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"preview"}})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	if got := getDeployment(t, deployment); got.ResourceVersion != deployment.ResourceVersion {
		t.Errorf("the preview changed the deployment, resourceVersion %s -> %s", deployment.ResourceVersion, got.ResourceVersion)
	}
	status := expectReady(t, wh, v1alpha1.ReasonPreviewed)
	if len(status.Workloads) != 1 {
		t.Fatalf("status.workloads = %+v, want the deployment", status.Workloads)
	}
	want := []string{
		"app: securityContext.seccompProfile.type = RuntimeDefault",
		"app: securityContext.allowPrivilegeEscalation = false",
		"app: resources.requests.cpu = 100m",
		"app: resources.requests.memory = 128Mi",
	}
	if diff := cmp.Diff(want, status.Workloads[0].Changes); diff != "" {
		t.Errorf("previewed changes mismatch (-want +got):\n%s", diff)
	}
}

// Applying sets the planned fields with the operator as their field manager, so the workload's
// managedFields show who set them.
func TestReconcileApplySetsFieldsWithOwner(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "apply")
	deployment := newDeployment("apply", "web", corev1.Container{Name: "app", Image: "app"})
	create(t, deployment)
	createPod(t, deployment, runningAs("app", 1000))
	wh := createHardening(t, "apply", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"apply"}, DryRun: ptr.To(false)})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	got := getDeployment(t, deployment)
	app := got.Spec.Template.Spec.Containers[0]
	if diff := cmp.Diff(hardenedAs(1000), app.SecurityContext); diff != "" {
		t.Errorf("securityContext mismatch (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(defaults, app.Resources.Requests); diff != "" {
		t.Errorf("requests mismatch (-want +got):\n%s", diff)
	}
	if !appliedByOperator(got) {
		t.Errorf("managedFields have no apply by %s: %+v", fieldOwner, got.ManagedFields)
	}
	expectReady(t, wh, v1alpha1.ReasonApplied)
}

// Server-side apply removes the fields an owner leaves out of its apply, so the second run must
// send the first run's fields again, or it would undo them and roll the pods out twice. Its new
// fields must also keep the container order: server-side apply reorders a list to match the
// request, and here the operator owned nothing on the first container before the second run.
func TestReconcileSecondRunKeepsPreviousFields(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "second")
	createNamespace(t, "second-extra")
	app := corev1.Container{
		Name:  "app",
		Image: "app",
		SecurityContext: &corev1.SecurityContext{
			SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			AllowPrivilegeEscalation: ptr.To(false),
		},
		Resources: corev1.ResourceRequirements{Requests: defaults},
	}
	deployment := newDeployment("second", "web", app, corev1.Container{Name: "sidecar", Image: "sidecar"})
	create(t, deployment)
	wh := createHardening(t, "second", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"second"}, DryRun: ptr.To(false)})

	// No pod reports its user yet, so the first run only fills the sidecar's seccomp profile,
	// privilege escalation and requests. The app container already has them.
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	// Now both containers run as UID 1000, and a new generation asks for another run.
	createPod(t, deployment, runningAs("app", 1000), runningAs("sidecar", 1000))
	base := wh.DeepCopy()
	wh.Spec.Namespaces = append(wh.Spec.Namespaces, "second-extra")
	if err := k8sClient.Patch(t.Context(), wh, client.MergeFrom(base)); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	got := getDeployment(t, deployment).Spec.Template.Spec.Containers
	if names := []string{got[0].Name, got[1].Name}; !slices.Equal(names, []string{"app", "sidecar"}) {
		t.Errorf("containers are in order %v, want [app sidecar]", names)
	}
	for _, c := range got {
		if diff := cmp.Diff(hardenedAs(1000), c.SecurityContext); diff != "" {
			t.Errorf("%s securityContext mismatch (-want +got):\n%s", c.Name, diff)
		}
	}
	if diff := cmp.Diff(defaults, got[1].Resources.Requests); diff != "" {
		t.Errorf("sidecar lost its requests (-want +got):\n%s", diff)
	}
}

// Skipped workloads are reported with their reason and left untouched.
func TestReconcileSkipsProtectedOptOutGitOps(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "skip-protected")
	createNamespace(t, "skip")
	protected := newDeployment("skip-protected", "web", corev1.Container{Name: "app", Image: "app"})
	optedOut := newDeployment("skip", "opted-out", corev1.Container{Name: "app", Image: "app"})
	optedOut.Labels = map[string]string{optOutLabel: "true"}
	argoCD := newDeployment("skip", "argo-cd", corev1.Container{Name: "app", Image: "app"})
	argoCD.Annotations = map[string]string{argoCDAnnotation: "shop:apps/Deployment:skip/argo-cd"}
	plain := newDeployment("skip", "plain", corev1.Container{Name: "app", Image: "app"})
	for _, d := range []*appsv1.Deployment{protected, optedOut, argoCD, plain} {
		create(t, d)
	}
	wh := createHardening(t, "skip", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"skip-protected", "skip"}, DryRun: ptr.To(false)})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	for _, d := range []*appsv1.Deployment{protected, optedOut, argoCD} {
		if got := getDeployment(t, d); got.ResourceVersion != d.ResourceVersion {
			t.Errorf("skipped deployment %s/%s was changed", d.Namespace, d.Name)
		}
	}
	if !appliedByOperator(getDeployment(t, plain)) {
		t.Error("the plain deployment was not hardened")
	}
	status := expectReady(t, wh, v1alpha1.ReasonApplied)
	skipped := map[string]string{}
	for _, result := range status.Workloads {
		skipped[result.Name] = result.Skipped
	}
	want := map[string]string{
		"web":       "protected namespace",
		"opted-out": "workload opted out with the-police.io/skip-hardening",
		"argo-cd":   "managed by Argo CD, change it in Git",
		"plain":     "",
	}
	if diff := cmp.Diff(want, skipped); diff != "" {
		t.Errorf("skip reasons by workload mismatch (-want +got):\n%s", diff)
	}
}

// RestrictedOverwrite must remove every added capability that the restricted standard forbids.
// The typed apply configurations leave an empty list out, and an apply without the list would keep
// what the manifest added.
func TestReconcileOverwriteRemovesAddedCapabilities(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "overwrite")
	security := &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN"}}}
	deployment := newDeployment("overwrite", "web", corev1.Container{Name: "app", Image: "app", SecurityContext: security})
	create(t, deployment)
	wh := createHardening(t, "overwrite", v1alpha1.WorkloadHardeningSpec{
		Namespaces: []string{"overwrite"},
		Mode:       v1alpha1.ModeRestrictedOverwrite,
		DryRun:     ptr.To(false),
	})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	got := getDeployment(t, deployment).Spec.Template.Spec.Containers[0].SecurityContext.Capabilities
	if diff := cmp.Diff(&corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}, got); diff != "" {
		t.Errorf("capabilities mismatch (-want +got):\n%s", diff)
	}
}

// The status lists at most 50 workloads, so a big namespace cannot grow the object past what the
// API server stores, while the summary still counts every workload.
func TestReconcileStatusIsCapped(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "capped")
	for i := range maxResults + 1 {
		create(t, newDeployment("capped", fmt.Sprintf("web-%02d", i), corev1.Container{Name: "app", Image: "app"}))
	}
	wh := createHardening(t, "capped", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"capped"}})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	status := expectReady(t, wh, v1alpha1.ReasonPreviewed)
	if len(status.Workloads) != maxResults || !status.Truncated || status.Summary.Workloads != maxResults+1 {
		t.Errorf("got %d workloads listed, truncated %v, summary %+v; want %d listed, truncated, %d counted",
			len(status.Workloads), status.Truncated, status.Summary, maxResults, maxResults+1)
	}
}

// The plan is made from the workload as it was read. If the workload changes before the apply, for
// example to an image that runs as root, the apply is refused and reported, never forced through.
func TestHardenReportsWorkloadChangedSinceRead(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "changed")
	deployment := newDeployment("changed", "web", corev1.Container{Name: "app", Image: "app"})
	create(t, deployment)
	read := deployment.DeepCopy()
	deployment.Spec.Template.Spec.Containers[0].Image = "app:v2"
	if err := k8sClient.Update(t.Context(), deployment); err != nil {
		t.Fatal(err)
	}

	wh := &v1alpha1.WorkloadHardening{Spec: v1alpha1.WorkloadHardeningSpec{Mode: v1alpha1.ModeSafe, DryRun: ptr.To(false)}}
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "changed"}}
	w := workload{Object: read, kind: "Deployment", selector: read.Spec.Selector, spec: read.Spec.Template.Spec}
	result, err := r.harden(t.Context(), wh, namespace, w)
	if err != nil {
		t.Fatal(err)
	}

	conflict := slices.ContainsFunc(result.Findings, func(f string) bool { return strings.HasPrefix(f, "Conflict: ") })
	if len(result.Changes) != 0 || !conflict {
		t.Errorf("result = %+v, want no changes and a Conflict finding", result)
	}
}

func TestSetStatus(t *testing.T) {
	results := []v1alpha1.WorkloadResult{
		{Name: "changed", Changes: []string{"app: securityContext.allowPrivilegeEscalation = false"}, Findings: []string{"app: RunsAsRoot: ..."}},
		{Name: "skipped", Skipped: "protected namespace"},
	}
	tests := []struct {
		name           string
		dryRun         bool
		missing        []string
		runErr         error
		wantStatus     metav1.ConditionStatus
		wantReason     string
		wantMessage    string
		wantGeneration int64
	}{
		{
			name:           "a preview",
			dryRun:         true,
			missing:        []string{"typo"},
			wantStatus:     metav1.ConditionTrue,
			wantReason:     v1alpha1.ReasonPreviewed,
			wantMessage:    "dryRun is true, so nothing was changed; namespaces not found: typo",
			wantGeneration: 2,
		},
		{
			name:           "an apply",
			wantStatus:     metav1.ConditionTrue,
			wantReason:     v1alpha1.ReasonApplied,
			wantMessage:    "the changes were applied",
			wantGeneration: 2,
		},
		{
			// The old generation stays, so the retry runs the spec again.
			name:           "a failed run",
			runErr:         errors.New("listing workloads in shop: timeout"),
			wantStatus:     metav1.ConditionFalse,
			wantReason:     v1alpha1.ReasonApplyFailed,
			wantMessage:    "listing workloads in shop: timeout",
			wantGeneration: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wh := &v1alpha1.WorkloadHardening{
				ObjectMeta: metav1.ObjectMeta{Generation: 2},
				Spec:       v1alpha1.WorkloadHardeningSpec{DryRun: ptr.To(tt.dryRun)},
				Status:     v1alpha1.WorkloadHardeningStatus{ObservedGeneration: 1},
			}

			setStatus(wh, results, tt.missing, tt.runErr)

			ready := meta.FindStatusCondition(wh.Status.Conditions, v1alpha1.ConditionReady)
			if ready.Status != tt.wantStatus || ready.Reason != tt.wantReason || ready.Message != tt.wantMessage {
				t.Errorf("Ready = %s %s %q, want %s %s %q", ready.Status, ready.Reason, ready.Message, tt.wantStatus, tt.wantReason, tt.wantMessage)
			}
			if wh.Status.ObservedGeneration != tt.wantGeneration {
				t.Errorf("observedGeneration = %d, want %d", wh.Status.ObservedGeneration, tt.wantGeneration)
			}
			wantSummary := v1alpha1.HardeningSummary{Workloads: 2, Changed: 1, Skipped: 1, Findings: 1}
			if wh.Status.Summary != wantSummary {
				t.Errorf("summary = %+v, want %+v", wh.Status.Summary, wantSummary)
			}
		})
	}
}

func newReconciler() *Reconciler {
	return &Reconciler{
		Client: k8sClient,
		Reader: k8sClient,
		Config: config.Config{
			ProtectedNamespaces: []string{"skip-protected"},
			Hardening:           config.Hardening{DefaultRequests: defaults},
		},
	}
}

// hardenedAs is what Safe mode sets on a bare container whose pods run as uid.
func hardenedAs(uid int64) *corev1.SecurityContext {
	return &corev1.SecurityContext{
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		AllowPrivilegeEscalation: ptr.To(false),
		RunAsNonRoot:             ptr.To(true),
		RunAsUser:                ptr.To(uid),
		RunAsGroup:               ptr.To(uid),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
}

func createNamespace(t *testing.T, name string) {
	t.Helper()
	create(t, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}})
}

// newDeployment returns a Deployment whose pods carry the label app=<name>.
func newDeployment(namespace, name string, containers ...corev1.Container) *appsv1.Deployment {
	match := map[string]string{"app": name}
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: namespace, Name: name},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: match},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: match},
				Spec:       corev1.PodSpec{Containers: containers},
			},
		},
	}
}

func create(t *testing.T, obj client.Object) {
	t.Helper()
	if err := k8sClient.Create(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
}

// createPod creates a running pod of the deployment, with the container statuses given. envtest runs
// no ReplicaSet controller or kubelet, so the test writes what they would.
func createPod(t *testing.T, d *appsv1.Deployment, statuses ...corev1.ContainerStatus) {
	t.Helper()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: d.Namespace, GenerateName: d.Name + "-", Labels: d.Spec.Template.Labels},
		Spec:       d.Spec.Template.Spec,
	}
	create(t, pod)
	pod.Status = corev1.PodStatus{Phase: corev1.PodRunning, ContainerStatuses: statuses}
	if err := k8sClient.Status().Update(t.Context(), pod); err != nil {
		t.Fatal(err)
	}
}

func createHardening(t *testing.T, name string, spec v1alpha1.WorkloadHardeningSpec) *v1alpha1.WorkloadHardening {
	t.Helper()
	wh := &v1alpha1.WorkloadHardening{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: spec}
	create(t, wh)
	return wh
}

// reconcileOnce runs the reconcile that the controller would run after a change to the spec.
func reconcileOnce(t *testing.T, r *Reconciler, wh *v1alpha1.WorkloadHardening) error {
	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(wh)})
	return err
}

func getDeployment(t *testing.T, d *appsv1.Deployment) *appsv1.Deployment {
	t.Helper()
	var got appsv1.Deployment
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(d), &got); err != nil {
		t.Fatal(err)
	}
	return &got
}

// expectReady checks that Ready is True with the reason, and that the run is recorded for the
// current generation. It returns the status.
func expectReady(t *testing.T, wh *v1alpha1.WorkloadHardening, reason string) v1alpha1.WorkloadHardeningStatus {
	t.Helper()
	var got v1alpha1.WorkloadHardening
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(wh), &got); err != nil {
		t.Fatal(err)
	}
	ready := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
	if ready == nil || ready.Status != metav1.ConditionTrue || ready.Reason != reason {
		t.Errorf("Ready condition = %+v, want True with reason %s", ready, reason)
	}
	if got.Status.ObservedGeneration != got.Generation {
		t.Errorf("status.observedGeneration = %d, want %d", got.Status.ObservedGeneration, got.Generation)
	}
	return got.Status
}

func appliedByOperator(obj metav1.Object) bool {
	return slices.ContainsFunc(obj.GetManagedFields(), func(entry metav1.ManagedFieldsEntry) bool {
		return entry.Manager == fieldOwner && entry.Operation == metav1.ManagedFieldsOperationApply
	})
}
