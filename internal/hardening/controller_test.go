package hardening

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
	"github.com/DaviPtrs/the-police/internal/config"
)

// Basic behaviour: the expected path of each function.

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
	status := expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonPreviewed)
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
	if got := metricValue(t, hardeningFindings.WithLabelValues("preview", "preview", "NoMemoryLimit")); got != 1 {
		t.Errorf("police_hardening_findings for NoMemoryLimit = %v, want 1", got)
	}
}

// Applying sets the planned fields with the operator as their field manager, so the workload's
// managedFields show who set them, and labels the workload with the request that changed it.
func TestReconcileApplySetsFieldsWithOwner(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "apply")
	deployment := newDeployment("apply", "web", corev1.Container{Name: "app", Image: "app"})
	create(t, deployment)
	createPod(t, deployment, runningAs("app", 1000))
	markRolledOut(t, deployment)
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
	if got.Labels[hardenedByLabel] != "apply" {
		t.Errorf("labels = %v, want %s=apply", got.Labels, hardenedByLabel)
	}
	if got := metricValue(t, hardeningChanges.WithLabelValues("apply", "securityContext.runAsNonRoot")); got != 1 {
		t.Errorf("police_hardening_changes_total for runAsNonRoot = %v, want 1", got)
	}
	expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut)
}

// StatefulSets and DaemonSets are read and applied through their own types, like Deployments.
func TestReconcileHardensStatefulSetsAndDaemonSets(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "kinds")
	match := map[string]string{"app": "kinds"}
	template := corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: match},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "app"}}},
	}
	statefulSet := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kinds", Name: "db"},
		Spec:       appsv1.StatefulSetSpec{Selector: &metav1.LabelSelector{MatchLabels: match}, Template: template},
	}
	daemonSet := &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kinds", Name: "agent"},
		Spec:       appsv1.DaemonSetSpec{Selector: &metav1.LabelSelector{MatchLabels: match}, Template: template},
	}
	create(t, statefulSet)
	create(t, daemonSet)
	wh := createHardening(t, "kinds", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"kinds"}, DryRun: ptr.To(false)})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	for _, obj := range []client.Object{statefulSet, daemonSet} {
		if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(obj), obj); err != nil {
			t.Fatal(err)
		}
		if !appliedByOperator(obj) || obj.GetLabels()[hardenedByLabel] != "kinds" {
			t.Errorf("%T %s has no apply by %s, or no %s label", obj, obj.GetName(), fieldOwner, hardenedByLabel)
		}
	}
	for kind, spec := range map[string]corev1.PodSpec{"StatefulSet": statefulSet.Spec.Template.Spec, "DaemonSet": daemonSet.Spec.Template.Spec} {
		if security := spec.Containers[0].SecurityContext; security == nil || security.SeccompProfile == nil {
			t.Errorf("%s securityContext = %+v, want the seccomp profile set", kind, security)
		}
	}
	if summary := expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut).Summary; summary.Changed != 2 {
		t.Errorf("summary = %+v, want both workloads changed", summary)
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
	status := expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut)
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

// The status lists at most 50 workloads, so a big namespace cannot grow the object past what the
// API server stores. The summary still counts every workload, and the rollouts of all of them are
// followed through the hardened-by label, not only those listed.
func TestReconcileStatusIsCapped(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "capped")
	for i := range maxResults + 1 {
		create(t, newDeployment("capped", fmt.Sprintf("web-%02d", i), corev1.Container{Name: "app", Image: "app"}))
	}
	wh := createHardening(t, "capped", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"capped"}, DryRun: ptr.To(false)})

	// The apply, then the first check of the rollouts it started.
	reconcileResult(t, r, wh)
	reconcileResult(t, r, wh)

	status := expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut)
	if len(status.Workloads) != maxResults || !status.Truncated {
		t.Errorf("got %d workloads listed, truncated %v; want %d listed, truncated", len(status.Workloads), status.Truncated, maxResults)
	}
	if status.Summary.Workloads != maxResults+1 || status.Summary.RollingOut != maxResults+1 {
		t.Errorf("summary = %+v, want %d workloads counted and %d rolling out", status.Summary, maxResults+1, maxResults+1)
	}
}

// An undo previews like an apply, then removes every field the operator set, its label included, so
// the pod template is back to what it was. It only touches what this request hardened, and keeps
// away from a workload that opted out since, like any run.
func TestReconcileUndoRemovesWhatItSet(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "undo")
	web := newDeployment("undo", "web", corev1.Container{Name: "app", Image: "app"})
	kept := newDeployment("undo", "kept", corev1.Container{Name: "app", Image: "app"})
	for _, d := range []*appsv1.Deployment{web, kept} {
		create(t, d)
		createPod(t, d, runningAs("app", 1000))
		markRolledOut(t, d)
	}
	before := getDeployment(t, web)
	wh := createHardening(t, "undo", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"undo"}, DryRun: ptr.To(false)})
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}
	hardened := getDeployment(t, web)
	// Created after the run, so this request never hardened it.
	create(t, newDeployment("undo", "later", corev1.Container{Name: "app", Image: "app"}))
	optedOut := getDeployment(t, kept)
	optedOut.Labels[optOutLabel] = "true"
	if err := k8sClient.Update(t.Context(), optedOut); err != nil {
		t.Fatal(err)
	}

	setSpec(t, wh, func(spec *v1alpha1.WorkloadHardeningSpec) { spec.Undo, spec.DryRun = true, ptr.To(true) })
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}
	status := expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonPreviewed)
	byName := map[string]v1alpha1.WorkloadResult{}
	for _, result := range status.Workloads {
		byName[result.Name] = result
	}
	if len(byName) != 2 || !slices.Contains(byName["web"].Changes, "app: securityContext.runAsNonRoot unset (was true)") || byName["kept"].Skipped == "" {
		t.Errorf("status.workloads = %+v, want web with runAsNonRoot to unset and kept skipped", status.Workloads)
	}
	if got := getDeployment(t, web); got.Generation != hardened.Generation {
		t.Error("the preview of the undo changed the deployment")
	}

	setSpec(t, wh, func(spec *v1alpha1.WorkloadHardeningSpec) { spec.DryRun = ptr.To(false) })
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}
	expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonReverted)
	got := getDeployment(t, web)
	if diff := cmp.Diff(before.Spec.Template, got.Spec.Template); diff != "" {
		t.Errorf("pod template after the undo mismatch (-before +after):\n%s", diff)
	}
	if _, labeled := got.Labels[hardenedByLabel]; labeled {
		t.Errorf("labels = %v, want no %s", got.Labels, hardenedByLabel)
	}
	if !ptr.Deref(getDeployment(t, kept).Spec.Template.Spec.Containers[0].SecurityContext.RunAsNonRoot, false) {
		t.Error("the undo changed kept, which opted out")
	}
	// Each run counts the findings from zero, and an undo reports none.
	if left := hardeningFindings.DeletePartialMatch(prometheus.Labels{"request": "undo"}); left != 0 {
		t.Errorf("police_hardening_findings has %d series left from the run before the undo", left)
	}
}

// A deleted request stops being reported, or its last findings would look current forever.
func TestReconcileForgetsDeletedRequest(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "forgets")
	create(t, newDeployment("forgets", "web", corev1.Container{Name: "app", Image: "app"}))
	wh := createHardening(t, "forgets", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"forgets"}})
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	if err := k8sClient.Delete(t.Context(), wh); err != nil {
		t.Fatal(err)
	}
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	for name, vec := range map[string]*prometheus.GaugeVec{"police_hardening_findings": hardeningFindings, "police_hardening_rollouts": hardeningRollouts} {
		if left := vec.DeletePartialMatch(prometheus.Labels{"request": "forgets"}); left != 0 {
			t.Errorf("%s still has %d series for the deleted request", name, left)
		}
	}
}

func TestSetStatus(t *testing.T) {
	results := []v1alpha1.WorkloadResult{
		{Name: "changed", Changes: []string{"app: securityContext.allowPrivilegeEscalation = false"}, Findings: []string{"app: RunsAsRoot: ..."}},
		{Name: "skipped", Skipped: "protected namespace"},
	}
	counted := v1alpha1.HardeningSummary{Workloads: 2, Changed: 1, Skipped: 1, Findings: 1}
	rollingOut := counted
	rollingOut.RollingOut = 1
	started := metav1.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		dryRun         bool
		missing        []string
		runErr         error
		wantStatus     metav1.ConditionStatus
		wantReason     string
		wantMessage    string
		wantGeneration int64
		wantAppliedAt  bool
		wantSummary    v1alpha1.HardeningSummary
	}{
		{
			name:           "a preview",
			dryRun:         true,
			missing:        []string{"typo"},
			wantStatus:     metav1.ConditionTrue,
			wantReason:     v1alpha1.ReasonPreviewed,
			wantMessage:    "dryRun is true, so nothing was changed",
			wantGeneration: 2,
			wantSummary:    counted,
		},
		{
			// Every changed workload starts a rollout.
			name:           "an apply",
			wantStatus:     metav1.ConditionFalse,
			wantReason:     v1alpha1.ReasonRollingOut,
			wantMessage:    "still rolling out: 1",
			wantGeneration: 2,
			wantAppliedAt:  true,
			wantSummary:    rollingOut,
		},
		{
			// The old generation stays, so the retry runs the spec again.
			name:           "a failed run",
			runErr:         errors.New("listing workloads in shop: timeout"),
			wantStatus:     metav1.ConditionFalse,
			wantReason:     v1alpha1.ReasonApplyFailed,
			wantMessage:    "listing workloads in shop: timeout",
			wantGeneration: 1,
			wantSummary:    counted,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wh := &v1alpha1.WorkloadHardening{
				ObjectMeta: metav1.ObjectMeta{Generation: 2},
				Spec:       v1alpha1.WorkloadHardeningSpec{DryRun: ptr.To(tt.dryRun)},
				Status:     v1alpha1.WorkloadHardeningStatus{ObservedGeneration: 1},
			}

			setStatus(wh, results, tt.missing, tt.runErr, started)

			ready := meta.FindStatusCondition(wh.Status.Conditions, v1alpha1.ConditionReady)
			if ready.Status != tt.wantStatus || ready.Reason != tt.wantReason || ready.Message != tt.wantMessage {
				t.Errorf("Ready = %s %s %q, want %s %s %q", ready.Status, ready.Reason, ready.Message, tt.wantStatus, tt.wantReason, tt.wantMessage)
			}
			if wh.Status.ObservedGeneration != tt.wantGeneration {
				t.Errorf("observedGeneration = %d, want %d", wh.Status.ObservedGeneration, tt.wantGeneration)
			}
			if gotAppliedAt := wh.Status.AppliedAt != nil && wh.Status.AppliedAt.Equal(&started); gotAppliedAt != tt.wantAppliedAt {
				t.Errorf("appliedAt = %v, want it set: %v", wh.Status.AppliedAt, tt.wantAppliedAt)
			}
			if !slices.Equal(wh.Status.MissingNamespaces, tt.missing) {
				t.Errorf("missingNamespaces = %v, want %v", wh.Status.MissingNamespaces, tt.missing)
			}
			if wh.Status.Summary != tt.wantSummary {
				t.Errorf("summary = %+v, want %+v", wh.Status.Summary, tt.wantSummary)
			}
		})
	}
}

// The Ready message names only the first failed workloads, so a big request cannot make it longer
// than the API server accepts.
func TestSetRolloutReadyNamesTheFirstFailures(t *testing.T) {
	var failed []string
	for i := range maxFailedNames + 2 {
		failed = append(failed, fmt.Sprintf("Deployment shop/web-%02d", i))
	}
	wh := &v1alpha1.WorkloadHardening{}

	setRolloutReady(wh, failed)

	ready := meta.FindStatusCondition(wh.Status.Conditions, v1alpha1.ConditionReady)
	if want := "Deployment shop/web-09, and 2 more; still rolling out: 0"; !strings.HasSuffix(ready.Message, want) {
		t.Errorf("Ready message = %q, want it to end with %q", ready.Message, want)
	}
}

// Tricky cases: edges that are easy to get wrong. The comment above each test says why.

// A run that fails on many workloads must still save its status. The API server refuses a condition
// message over 32768 bytes, so the message names only the first failures.
func TestSetStatusNamesTheFirstFailures(t *testing.T) {
	var errs []error
	for i := range maxFailedNames + 2 {
		errs = append(errs, fmt.Errorf("Deployment shop/web-%02d: admission webhook denied the request", i))
	}
	wh := &v1alpha1.WorkloadHardening{}

	setStatus(wh, nil, nil, errors.Join(errs...), metav1.Now())

	ready := meta.FindStatusCondition(wh.Status.Conditions, v1alpha1.ConditionReady)
	if want := "web-09: admission webhook denied the request\nand 2 more"; !strings.HasSuffix(ready.Message, want) {
		t.Errorf("Ready message = %q, want it to end with %q", ready.Message, want)
	}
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
	markRolledOut(t, deployment)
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

// An undo puts back the values RestrictedOverwrite replaced. Setting privileged back while the
// operator's allowPrivilegeEscalation=false is still there would be rejected, so it is one apply.
func TestReconcileUndoRestoresOverwrittenValues(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "undo-overwrite")
	security := &corev1.SecurityContext{
		Privileged:   ptr.To(true),
		Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"NET_ADMIN"}},
	}
	deployment := newDeployment("undo-overwrite", "web", corev1.Container{Name: "app", Image: "app", SecurityContext: security})
	// Replaced through the container, so the undo must remove the container's value, not copy this one.
	deployment.Spec.Template.Spec.SecurityContext = &corev1.PodSecurityContext{RunAsNonRoot: ptr.To(false)}
	create(t, deployment)
	before := getDeployment(t, deployment)
	wh := createHardening(t, "undo-overwrite", v1alpha1.WorkloadHardeningSpec{
		Namespaces: []string{"undo-overwrite"},
		Mode:       v1alpha1.ModeRestrictedOverwrite,
		DryRun:     ptr.To(false),
	})
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}
	if got := getDeployment(t, deployment).Spec.Template.Spec.Containers[0].SecurityContext; ptr.Deref(got.Privileged, true) {
		t.Fatalf("securityContext after the overwrite = %+v, want privileged false", got)
	}

	setSpec(t, wh, func(spec *v1alpha1.WorkloadHardeningSpec) { spec.Undo = true })
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonReverted)
	if diff := cmp.Diff(before.Spec.Template, getDeployment(t, deployment).Spec.Template); diff != "" {
		t.Errorf("pod template after the undo mismatch (-before +after):\n%s", diff)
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

	wh := &v1alpha1.WorkloadHardening{ObjectMeta: metav1.ObjectMeta{Name: "changed"}, Spec: v1alpha1.WorkloadHardeningSpec{Mode: v1alpha1.ModeSafe, DryRun: ptr.To(false)}}
	namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "changed"}}
	w := workload{Object: read, kind: "Deployment", selector: read.Spec.Selector, spec: read.Spec.Template.Spec}
	result, err := r.harden(t.Context(), wh, namespace, w, defaults)
	if err != nil {
		t.Fatal(err)
	}

	conflict := slices.ContainsFunc(result.Findings, func(f string) bool { return strings.HasPrefix(f, "Conflict: ") })
	if len(result.Changes) != 0 || !conflict {
		t.Errorf("result = %+v, want no changes and a Conflict finding", result)
	}
	if got := metricValue(t, hardeningFindings.WithLabelValues("changed", "changed", "Conflict")); got != 1 {
		t.Errorf("police_hardening_findings for Conflict = %v, want 1", got)
	}
}

// After an apply, the status follows each changed workload until its pods run the new template. A
// failed rollout shows at once, while the others are still followed.
func TestReconcileTracksRollout(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "rollout")
	healthy := newDeployment("rollout", "healthy", corev1.Container{Name: "app", Image: "app"})
	broken := newDeployment("rollout", "broken", corev1.Container{Name: "app", Image: "app"})
	deleted := newDeployment("rollout", "deleted", corev1.Container{Name: "app", Image: "app"})
	// Never rolls out, but the request does not change it, so its rollout is not this request's.
	untouched := newDeployment("rollout", "untouched", corev1.Container{Name: "app", Image: "app"})
	untouched.Labels = map[string]string{optOutLabel: "true"}
	for _, d := range []*appsv1.Deployment{healthy, broken, deleted, untouched} {
		create(t, d)
	}
	wh := createHardening(t, "rollout", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"rollout"}, DryRun: ptr.To(false)})

	if got := reconcileResult(t, r, wh); got.RequeueAfter != rolloutPollInterval {
		t.Errorf("after the apply, RequeueAfter = %v, want %v", got.RequeueAfter, rolloutPollInterval)
	}
	expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut)

	// One rollout passes its progress deadline, one has not started yet, and one workload is gone.
	writeDeploymentStatus(t, broken, appsv1.DeploymentStatus{Conditions: []appsv1.DeploymentCondition{
		{Type: appsv1.DeploymentProgressing, Status: corev1.ConditionFalse, Reason: "ProgressDeadlineExceeded"},
	}})
	if err := k8sClient.Delete(t.Context(), deleted); err != nil {
		t.Fatal(err)
	}
	if got := reconcileResult(t, r, wh); got.RequeueAfter != rolloutPollInterval {
		t.Errorf("while one rollout runs, RequeueAfter = %v, want %v", got.RequeueAfter, rolloutPollInterval)
	}
	status := expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRolloutFailed)
	if status.Summary.RollingOut != 1 || status.Summary.RolloutFailed != 1 {
		t.Errorf("summary = %+v, want 1 rolling out and 1 failed", status.Summary)
	}

	// The last rollout finishes, so the tracking ends.
	markRolledOut(t, healthy)
	if got := reconcileResult(t, r, wh); got.RequeueAfter != 0 {
		t.Errorf("once every rollout ended, RequeueAfter = %v, want 0", got.RequeueAfter)
	}
	status = expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRolloutFailed)
	if status.Summary.RollingOut != 0 || status.Summary.RolloutFailed != 1 {
		t.Errorf("summary = %+v, want 0 rolling out and 1 failed", status.Summary)
	}
	ready := meta.FindStatusCondition(status.Conditions, v1alpha1.ConditionReady)
	if wantMessage := "not rolled out: Deployment rollout/broken; still rolling out: 0"; ready.Message != wantMessage {
		t.Errorf("Ready message = %q, want %q", ready.Message, wantMessage)
	}
	if got := metricValue(t, hardeningRollouts.WithLabelValues("rollout", "failed")); got != 1 {
		t.Errorf("police_hardening_rollouts failed = %v, want 1", got)
	}

	// A new leader starts with no series, but the alert on a failed rollout must not clear.
	forgetRequest("rollout")
	reconcileResult(t, r, wh)
	if got := metricValue(t, hardeningRollouts.WithLabelValues("rollout", "failed")); got != 1 {
		t.Errorf("after a restart, police_hardening_rollouts failed = %v, want 1", got)
	}
}

// A run that fails half way is retried, and the retry finds nothing left to change on the workloads
// the first attempt changed. Their rollouts must still be followed, or a broken one would never show.
func TestReconcileRetryFollowsEveryRollout(t *testing.T) {
	createNamespace(t, "retry")
	for _, name := range []string{"done", "refused"} {
		create(t, newDeployment("retry", name, corev1.Container{Name: "app", Image: "app"}))
	}
	wh := createHardening(t, "retry", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"retry"}, DryRun: ptr.To(false)})
	refusals := 1
	r := newReconciler()
	r.Client = interceptor.NewClient(k8sClient, interceptor.Funcs{
		Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			if named, ok := obj.(interface{ GetName() string }); ok && named.GetName() == "refused" && refusals > 0 {
				refusals--
				return errors.New("admission webhook denied the request")
			}
			return c.Apply(ctx, obj, opts...)
		},
	})

	if err := reconcileOnce(t, r, wh); err == nil {
		t.Fatal("the first attempt succeeded, want the refused apply to fail it")
	}
	reconcileResult(t, r, wh)

	status := expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut)
	if status.Summary.RollingOut != 2 {
		t.Errorf("summary = %+v, want the rollouts of both deployments followed", status.Summary)
	}
}

// A rollout check that fails half way must not save its count. A count of zero would end the
// tracking, and a rollout that breaks after that would never show.
func TestReconcileKeepsTrackingAfterFailedList(t *testing.T) {
	createNamespace(t, "tracking")
	create(t, newDeployment("tracking", "web", corev1.Container{Name: "app", Image: "app"}))
	wh := createHardening(t, "tracking", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"tracking"}, DryRun: ptr.To(false)})
	r := newReconciler()
	reconcileResult(t, r, wh)

	r.Reader = interceptor.NewClient(k8sClient, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, deployments := list.(*appsv1.DeploymentList); deployments {
				return errors.New("the server was unable to return a response in the time allotted")
			}
			return c.List(ctx, list, opts...)
		},
	})
	if err := reconcileOnce(t, r, wh); err == nil {
		t.Fatal("the check succeeded, want the failed list to fail it")
	}

	status := expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut)
	if status.Summary.RollingOut != 1 {
		t.Errorf("summary = %+v, want the rollout still counted", status.Summary)
	}
}

// Pods of an older template, as in a paused rollout, may run another image. The user they report
// is no evidence for the template the operator changes, or Safe mode could pin it on an image that
// runs as root.
func TestReconcileTrustsPodsOnlyAfterRollout(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "paused")
	deployment := newDeployment("paused", "web", corev1.Container{Name: "app", Image: "app"})
	create(t, deployment)
	createPod(t, deployment, runningAs("app", 1000))
	// The one pod still runs the template from before.
	writeDeploymentStatus(t, deployment, appsv1.DeploymentStatus{Replicas: 1, ReadyReplicas: 1, AvailableReplicas: 1})
	wh := createHardening(t, "paused", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"paused"}})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	result := expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonPreviewed).Workloads[0]
	if !slices.ContainsFunc(result.Findings, func(f string) bool { return strings.Contains(f, "UnknownUser") }) {
		t.Errorf("findings = %v, want UnknownUser while the rollout has not finished", result.Findings)
	}
	if slices.ContainsFunc(result.Changes, func(c string) bool { return strings.Contains(c, "runAsUser") }) {
		t.Errorf("changes = %v, want no runAsUser taken from pods of an older template", result.Changes)
	}
}

// A LimitRange gives the pods of its namespace their requests. A default request from the operator
// would replace a larger one, or break the LimitRange's bounds so that the pods would not start.
func TestReconcileLeavesResourcesToLimitRange(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "limit-range")
	create(t, &corev1.LimitRange{
		ObjectMeta: metav1.ObjectMeta{Namespace: "limit-range", Name: "defaults"},
		Spec:       corev1.LimitRangeSpec{Limits: []corev1.LimitRangeItem{{Type: corev1.LimitTypeContainer, DefaultRequest: defaults}}},
	})
	create(t, newDeployment("limit-range", "web", corev1.Container{Name: "app", Image: "app"}))
	wh := createHardening(t, "limit-range", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"limit-range"}})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	result := expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonPreviewed).Workloads[0]
	for _, line := range slices.Concat(result.Changes, result.Findings) {
		if strings.Contains(line, "resources.") {
			t.Errorf("status has %q, want the resources left to the LimitRange", line)
		}
	}
}

// Whoever can edit a workload can rewrite the originals annotation. The undo must not write their
// values with the operator's permissions: only the annotation the operator wrote counts.
func TestReconcileUndoIgnoresOthersAnnotation(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "forged")
	deployment := newDeployment("forged", "web", corev1.Container{Name: "app", Image: "app"})
	create(t, deployment)
	wh := createHardening(t, "forged", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"forged"}, DryRun: ptr.To(false)})
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}
	forged := getDeployment(t, deployment)
	forged.Annotations = map[string]string{originalsAnnotation: `{"app":{"securityContext.privileged":true}}`}
	if err := k8sClient.Update(t.Context(), forged); err != nil {
		t.Fatal(err)
	}

	setSpec(t, wh, func(spec *v1alpha1.WorkloadHardeningSpec) { spec.Undo = true })
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonReverted)
	if got := getDeployment(t, deployment).Spec.Template.Spec.Containers[0].SecurityContext; got != nil {
		t.Errorf("securityContext after the undo = %+v, want none, and no privileged from the annotation", got)
	}
}

// A replaced field that the owner set again since is theirs. The undo keeps their value instead of
// the old one, which the API server would refuse as a conflict.
func TestReconcileUndoKeepsValueSetAgain(t *testing.T) {
	r := newReconciler()
	createNamespace(t, "set-again")
	security := &corev1.SecurityContext{SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}}
	deployment := newDeployment("set-again", "web", corev1.Container{Name: "app", Image: "app", SecurityContext: security})
	create(t, deployment)
	wh := createHardening(t, "set-again", v1alpha1.WorkloadHardeningSpec{
		Namespaces: []string{"set-again"},
		Mode:       v1alpha1.ModeRestrictedOverwrite,
		DryRun:     ptr.To(false),
	})
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}
	localhost := &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeLocalhost, LocalhostProfile: ptr.To("profiles/app.json")}
	edited := getDeployment(t, deployment)
	edited.Spec.Template.Spec.Containers[0].SecurityContext.SeccompProfile = localhost
	if err := k8sClient.Update(t.Context(), edited); err != nil {
		t.Fatal(err)
	}

	setSpec(t, wh, func(spec *v1alpha1.WorkloadHardeningSpec) { spec.Undo = true })
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	if findings := expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonReverted).Workloads[0].Findings; len(findings) != 0 {
		t.Errorf("findings = %v, want the undo applied without a conflict", findings)
	}
	got := getDeployment(t, deployment).Spec.Template.Spec.Containers[0].SecurityContext
	if diff := cmp.Diff(&corev1.SecurityContext{SeccompProfile: localhost}, got); diff != "" {
		t.Errorf("securityContext after the undo mismatch (-want +got):\n%s", diff)
	}
}

// During a rollout, the Deployment controller keeps writing the status, which changes the
// resourceVersion. An undo, most needed then, must not be refused for it.
func TestReconcileUndoDuringRollout(t *testing.T) {
	createNamespace(t, "undo-rollout")
	deployment := newDeployment("undo-rollout", "web", corev1.Container{Name: "app", Image: "app"})
	create(t, deployment)
	wh := createHardening(t, "undo-rollout", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"undo-rollout"}, DryRun: ptr.To(false)})
	r := newReconciler()
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	setSpec(t, wh, func(spec *v1alpha1.WorkloadHardeningSpec) { spec.Undo = true })
	r.Client = interceptor.NewClient(k8sClient, interceptor.Funcs{
		Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			markRolledOut(t, deployment)
			return c.Apply(ctx, obj, opts...)
		},
	})
	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	if findings := expectReady(t, wh, metav1.ConditionTrue, v1alpha1.ReasonReverted).Workloads[0].Findings; len(findings) != 0 {
		t.Errorf("findings = %v, want the undo applied", findings)
	}
	if got := getDeployment(t, deployment).Spec.Template.Spec.Containers[0].SecurityContext; got != nil {
		t.Errorf("securityContext after the undo = %+v, want none", got)
	}
}

// The Deployment controller writes the status during a rollout, which changes the resourceVersion.
// An apply refused only for that is sent again: the plan came from the spec, which still holds.
func TestHardenResendsAfterStatusUpdate(t *testing.T) {
	createNamespace(t, "status-update")
	deployment := newDeployment("status-update", "web", corev1.Container{Name: "app", Image: "app"})
	create(t, deployment)
	wh := createHardening(t, "status-update", v1alpha1.WorkloadHardeningSpec{Namespaces: []string{"status-update"}, DryRun: ptr.To(false)})
	statusUpdates := 1
	r := newReconciler()
	r.Client = interceptor.NewClient(k8sClient, interceptor.Funcs{
		Apply: func(ctx context.Context, c client.WithWatch, obj runtime.ApplyConfiguration, opts ...client.ApplyOption) error {
			if statusUpdates > 0 {
				statusUpdates--
				markRolledOut(t, deployment)
			}
			return c.Apply(ctx, obj, opts...)
		},
	})

	if err := reconcileOnce(t, r, wh); err != nil {
		t.Fatal(err)
	}

	result := expectReady(t, wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut).Workloads[0]
	conflict := slices.ContainsFunc(result.Findings, func(f string) bool { return strings.HasPrefix(f, "Conflict: ") })
	if len(result.Changes) == 0 || conflict {
		t.Errorf("result = %+v, want the changes applied and no Conflict", result)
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

// reconcileResult runs one reconcile that must succeed and returns when it asks to run again.
func reconcileResult(t *testing.T, r *Reconciler, wh *v1alpha1.WorkloadHardening) ctrl.Result {
	t.Helper()
	result, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(wh)})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// writeDeploymentStatus writes the status the Deployment controller would, for the deployment's
// current generation. envtest runs no Deployment controller.
func writeDeploymentStatus(t *testing.T, d *appsv1.Deployment, status appsv1.DeploymentStatus) {
	t.Helper()
	got := getDeployment(t, d)
	status.ObservedGeneration = got.Generation
	got.Status = status
	if err := k8sClient.Status().Update(t.Context(), got); err != nil {
		t.Fatal(err)
	}
}

// markRolledOut writes the status of a deployment whose one pod runs its current template.
func markRolledOut(t *testing.T, d *appsv1.Deployment) {
	t.Helper()
	writeDeploymentStatus(t, d, appsv1.DeploymentStatus{Replicas: 1, UpdatedReplicas: 1, ReadyReplicas: 1, AvailableReplicas: 1})
}

func getDeployment(t *testing.T, d *appsv1.Deployment) *appsv1.Deployment {
	t.Helper()
	var got appsv1.Deployment
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(d), &got); err != nil {
		t.Fatal(err)
	}
	return &got
}

// expectReady checks the Ready condition, and that the run is recorded for the current generation.
// It returns the status.
func expectReady(t *testing.T, wh *v1alpha1.WorkloadHardening, status metav1.ConditionStatus, reason string) v1alpha1.WorkloadHardeningStatus {
	t.Helper()
	var got v1alpha1.WorkloadHardening
	if err := k8sClient.Get(t.Context(), client.ObjectKeyFromObject(wh), &got); err != nil {
		t.Fatal(err)
	}
	ready := meta.FindStatusCondition(got.Status.Conditions, v1alpha1.ConditionReady)
	if ready == nil || ready.Status != status || ready.Reason != reason {
		t.Errorf("Ready condition = %+v, want status %s and reason %s", ready, status, reason)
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

// setSpec changes the spec of a WorkloadHardening, which starts a new generation.
func setSpec(t *testing.T, wh *v1alpha1.WorkloadHardening, change func(*v1alpha1.WorkloadHardeningSpec)) {
	t.Helper()
	base := wh.DeepCopy()
	change(&wh.Spec)
	if err := k8sClient.Patch(t.Context(), wh, client.MergeFrom(base)); err != nil {
		t.Fatal(err)
	}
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
