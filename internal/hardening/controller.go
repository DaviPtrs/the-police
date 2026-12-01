package hardening

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
	"github.com/DaviPtrs/the-police/internal/config"
)

const (
	// maxResults caps status.workloads. The summary still counts every workload.
	maxResults = 50
	// maxFailedNames caps the failed workloads that the Ready message names.
	maxFailedNames = 10
)

// Reconciler runs each WorkloadHardening once per spec generation.
type Reconciler struct {
	client.Client
	// Reader reads namespaces and workloads from the API server instead of the cache. Each apply is
	// built from the fields the operator owns on the workload, and a stale copy would drop some.
	Reader client.Reader
	Config config.Config
}

// workload is a Deployment, StatefulSet or DaemonSet, with the parts hardening reads.
type workload struct {
	client.Object
	kind     string
	selector *metav1.LabelSelector
	spec     corev1.PodSpec
}

// Reads through the cache need list and watch; get is only for reads straight from the API server.
// +kubebuilder:rbac:groups=the-police.io,resources=workloadhardenings,verbs=list;watch
// +kubebuilder:rbac:groups=the-police.io,resources=workloadhardenings/status,verbs=patch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get
// +kubebuilder:rbac:groups="",resources=limitranges,verbs=list
// +kubebuilder:rbac:groups=apps,resources=deployments;statefulsets;daemonsets,verbs=get;list;patch
// +kubebuilder:rbac:groups="",resources=pods,verbs=list;watch

// Reconcile hardens, or previews, the workloads of one WorkloadHardening when its spec is new, then
// follows the rollouts the apply started. It records both in the status.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var wh v1alpha1.WorkloadHardening
	if err := r.Get(ctx, req.NamespacedName, &wh); err != nil {
		if apierrors.IsNotFound(err) {
			forgetRequest(req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !wh.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	base := wh.DeepCopy()

	logger := log.FromContext(ctx)
	var err error
	switch {
	case wh.Status.ObservedGeneration != wh.Generation:
		logger.V(1).Info("Running", "generation", wh.Generation, "mode", wh.Spec.Mode, "dryRun", ptr.Deref(wh.Spec.DryRun, true), "undo", wh.Spec.Undo)
		started := metav1.Now().Rfc3339Copy()
		results, missing, runErr := r.run(ctx, &wh)
		setStatus(&wh, results, missing, runErr, started)
		// A failed run keeps the old observedGeneration, so the retry runs it again. Workloads
		// already done have nothing left to change.
		err = runErr
		if runErr == nil && wh.Status.AppliedAt != nil {
			// After a retry, the workloads the first attempt changed show no changes, so the
			// rollouts are counted from the label that every workload this request changed carries.
			if trackErr := r.trackRollouts(ctx, &wh); trackErr != nil {
				return ctrl.Result{}, trackErr
			}
		}
	case wh.Status.Summary.RollingOut > 0:
		logger.V(1).Info("Checking rollouts", "rollingOut", wh.Status.Summary.RollingOut)
		// A count cut short is not saved: zero still rolling out would end the tracking.
		if trackErr := r.trackRollouts(ctx, &wh); trackErr != nil {
			return ctrl.Result{}, trackErr
		}
	default:
		// One run per generation, like a Job: a restart of the operator must not harden again.
		logger.V(1).Info("Nothing to do: this generation already ran", "generation", wh.Generation)
		// A new leader starts with no series, and a failed rollout must still show.
		recordRollouts(wh.Name, wh.Status.Summary)
		return ctrl.Result{}, nil
	}
	// Errors are logged by controller-runtime; this records the decisions that are not errors.
	if err == nil {
		ready := meta.FindStatusCondition(wh.Status.Conditions, v1alpha1.ConditionReady)
		logger.V(1).Info("Decided", "reason", ready.Reason, "message", ready.Message, "summary", wh.Status.Summary)
	}

	recordRollouts(wh.Name, wh.Status.Summary)
	if patchErr := r.Status().Patch(ctx, &wh, client.MergeFrom(base)); patchErr != nil {
		return ctrl.Result{}, fmt.Errorf("patching status: %w", patchErr)
	}
	if err == nil && wh.Status.Summary.RollingOut > 0 {
		return ctrl.Result{RequeueAfter: rolloutPollInterval}, nil
	}
	return ctrl.Result{}, err
}

// run hardens the workloads of each namespace in the spec, or undoes the hardening, or previews
// either. A failure does not stop the other namespaces and workloads; the failures are returned
// together.
func (r *Reconciler) run(ctx context.Context, wh *v1alpha1.WorkloadHardening) ([]v1alpha1.WorkloadResult, []string, error) {
	resetFindings(wh.Name)
	var results []v1alpha1.WorkloadResult
	var missing []string
	var errs []error
	for _, name := range wh.Spec.Namespaces {
		var namespace corev1.Namespace
		err := r.Reader.Get(ctx, client.ObjectKey{Name: name}, &namespace)
		if apierrors.IsNotFound(err) {
			missing = append(missing, name)
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("getting namespace %s: %w", name, err))
			continue
		}

		var options []client.ListOption
		if wh.Spec.Undo {
			// An undo only touches what this request hardened, which carries its label.
			options = append(options, client.MatchingLabels{hardenedByLabel: wh.Name})
		}
		defaults := r.Config.Hardening.DefaultRequests
		var limitRanges corev1.LimitRangeList
		if err := r.Reader.List(ctx, &limitRanges, client.InNamespace(name)); err != nil {
			errs = append(errs, fmt.Errorf("listing limit ranges in %s: %w", name, err))
			continue
		}
		if len(limitRanges.Items) > 0 {
			// A LimitRange gives the pods their defaults and bounds; a default of ours could replace
			// a larger request or break a bound, and then the pods would not start.
			defaults = nil
		}
		workloads, err := r.listWorkloads(ctx, name, options...)
		if err != nil {
			errs = append(errs, fmt.Errorf("listing workloads in %s: %w", name, err))
			continue
		}
		for _, w := range workloads {
			var result v1alpha1.WorkloadResult
			if wh.Spec.Undo {
				result, err = r.undo(ctx, wh, &namespace, w)
			} else {
				result, err = r.harden(ctx, wh, &namespace, w, defaults)
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("%s %s/%s: %w", w.kind, name, w.GetName(), err))
			}
			results = append(results, result)
		}
	}
	return results, missing, errors.Join(errs...)
}

// listWorkloads returns the Deployments, StatefulSets and DaemonSets of a namespace that match the
// options.
func (r *Reconciler) listWorkloads(ctx context.Context, namespace string, options ...client.ListOption) ([]workload, error) {
	var deployments appsv1.DeploymentList
	var statefulSets appsv1.StatefulSetList
	var daemonSets appsv1.DaemonSetList
	for _, list := range []client.ObjectList{&deployments, &statefulSets, &daemonSets} {
		if err := r.Reader.List(ctx, list, append(options, client.InNamespace(namespace))...); err != nil {
			return nil, err
		}
	}

	var workloads []workload
	for i := range deployments.Items {
		d := &deployments.Items[i]
		workloads = append(workloads, workload{Object: d, kind: "Deployment", selector: d.Spec.Selector, spec: d.Spec.Template.Spec})
	}
	for i := range statefulSets.Items {
		s := &statefulSets.Items[i]
		workloads = append(workloads, workload{Object: s, kind: "StatefulSet", selector: s.Spec.Selector, spec: s.Spec.Template.Spec})
	}
	for i := range daemonSets.Items {
		d := &daemonSets.Items[i]
		workloads = append(workloads, workload{Object: d, kind: "DaemonSet", selector: d.Spec.Selector, spec: d.Spec.Template.Spec})
	}
	return workloads, nil
}

// harden plans one workload and applies the plan, or previews it with a dry run of the same apply.
// defaults are the requests given to containers with none; nil leaves the resources alone.
func (r *Reconciler) harden(ctx context.Context, wh *v1alpha1.WorkloadHardening, namespace *corev1.Namespace, w workload, defaults corev1.ResourceList) (v1alpha1.WorkloadResult, error) {
	result := v1alpha1.WorkloadResult{Kind: w.kind, Namespace: w.GetNamespace(), Name: w.GetName()}
	logger := log.FromContext(ctx).WithValues("workload", fmt.Sprintf("%s %s/%s", w.kind, w.GetNamespace(), w.GetName()))
	if reason := skipReason(r.Config, namespace, w, w.spec); reason != "" {
		logger.V(1).Info("Skipped", "reason", reason)
		result.Skipped = reason
		return result, nil
	}

	// Pods of an older template, as in a paused rollout, may run another image, so the user they
	// report is evidence only once every pod runs the current template.
	var identities map[string]Identity
	if rolledOut(w.Object) {
		pods, err := r.podsOf(ctx, w)
		if err != nil {
			return result, err
		}
		identities = observedIdentities(pods)
	}
	plan := planPodSpec(w.spec, identities, wh.Spec.Mode, defaults)
	logger.V(1).Info("Planned", "changes", len(plan.Changes), "findings", len(plan.Findings))
	for _, finding := range plan.Findings {
		hardeningFindings.WithLabelValues(wh.Name, w.GetNamespace(), finding.Code).Inc()
	}
	result.Findings = asStrings(plan.Findings)
	if len(plan.Changes) == 0 {
		return result, nil
	}

	apply, err := buildApply(w.Object, w.spec, plan, wh.Name)
	if err != nil {
		return result, err
	}
	// Replacing a value someone else set means taking that field over from them.
	force := wh.Spec.Mode == v1alpha1.ModeRestrictedOverwrite
	conflict, err := r.send(ctx, wh, apply, force)
	if err == nil && conflict != "" {
		conflict, err = r.resendIfSpecUnchanged(ctx, wh, w, apply, force)
	}
	if err != nil {
		return result, err
	}
	if conflict != "" {
		hardeningFindings.WithLabelValues(wh.Name, w.GetNamespace(), "Conflict").Inc()
		result.Findings = append(result.Findings, conflict)
		return result, nil
	}
	if !ptr.Deref(wh.Spec.DryRun, true) {
		logger.Info("Hardened workload", "changes", len(plan.Changes))
		for _, change := range plan.Changes {
			hardeningChanges.WithLabelValues(w.GetNamespace(), change.Field).Inc()
		}
	}
	result.Changes = asStrings(plan.Changes)
	return result, nil
}

// undo removes what the operator set on one workload this request hardened and sets back the values
// RestrictedOverwrite replaced, or previews it with a dry run of the same apply.
func (r *Reconciler) undo(ctx context.Context, wh *v1alpha1.WorkloadHardening, namespace *corev1.Namespace, w workload) (v1alpha1.WorkloadResult, error) {
	result := v1alpha1.WorkloadResult{Kind: w.kind, Namespace: w.GetNamespace(), Name: w.GetName()}
	logger := log.FromContext(ctx).WithValues("workload", fmt.Sprintf("%s %s/%s", w.kind, w.GetNamespace(), w.GetName()))
	if reason := skipReason(r.Config, namespace, w, w.spec); reason != "" {
		logger.V(1).Info("Skipped", "reason", reason)
		result.Skipped = reason
		return result, nil
	}

	apply, undone, err := buildUndo(w.Object, w.spec)
	if err != nil {
		return result, err
	}
	logger.V(1).Info("Planned undo", "changes", len(undone))
	conflict, err := r.send(ctx, wh, apply, false)
	if err != nil {
		return result, err
	}
	if conflict != "" {
		hardeningFindings.WithLabelValues(wh.Name, w.GetNamespace(), "Conflict").Inc()
		result.Findings = append(result.Findings, conflict)
		return result, nil
	}
	if !ptr.Deref(wh.Spec.DryRun, true) {
		logger.Info("Reverted hardening", "changes", len(undone))
	}
	result.Changes = undone
	return result, nil
}

// send applies a request, or dry-runs it in a preview. A conflict comes back as a finding instead of
// an error: another owner holds a field the request sets, or the workload changed after it was read.
func (r *Reconciler) send(ctx context.Context, wh *v1alpha1.WorkloadHardening, apply *unstructured.Unstructured, force bool) (string, error) {
	options := []client.ApplyOption{client.FieldOwner(fieldOwner)}
	if ptr.Deref(wh.Spec.DryRun, true) {
		options = append(options, client.DryRunAll)
	}
	if force {
		options = append(options, client.ForceOwnership)
	}
	err := r.Apply(ctx, client.ApplyConfigurationFromUnstructured(apply), options...)
	if apierrors.IsConflict(err) {
		return "Conflict: " + err.Error(), nil
	}
	return "", err
}

// resendIfSpecUnchanged sends a refused apply once more when only the workload's status changed since
// it was read. The controller's status updates change the resourceVersion too, but the plan was made
// from the spec, which still holds.
func (r *Reconciler) resendIfSpecUnchanged(ctx context.Context, wh *v1alpha1.WorkloadHardening, w workload, apply *unstructured.Unstructured, force bool) (string, error) {
	latest := w.Object.DeepCopyObject().(client.Object)
	if err := r.Reader.Get(ctx, client.ObjectKeyFromObject(w.Object), latest); err != nil {
		return "", err
	}
	if latest.GetGeneration() != w.GetGeneration() {
		return "Conflict: the workload's spec changed after it was read", nil
	}
	apply.SetResourceVersion(latest.GetResourceVersion())
	return r.send(ctx, wh, apply, force)
}

// podsOf returns every pod the workload's selector matches, whatever its phase. A pod that does not
// report its user yet, such as a new one in a rollout, must count as missing evidence.
func (r *Reconciler) podsOf(ctx context.Context, w workload) ([]corev1.Pod, error) {
	selector, err := metav1.LabelSelectorAsSelector(w.selector)
	if err != nil {
		return nil, err
	}
	var pods corev1.PodList
	if err := r.List(ctx, &pods, client.InNamespace(w.GetNamespace()), client.MatchingLabelsSelector{Selector: selector}); err != nil {
		return nil, err
	}
	return pods.Items, nil
}

// setStatus records the results of a run and the Ready condition that sums it up.
func setStatus(wh *v1alpha1.WorkloadHardening, results []v1alpha1.WorkloadResult, missing []string, runErr error, started metav1.Time) {
	wh.Status.Summary = summarize(results)
	wh.Status.Workloads = results[:min(len(results), maxResults)]
	wh.Status.Truncated = len(results) > maxResults
	wh.Status.MissingNamespaces = missing
	wh.Status.AppliedAt = nil

	switch {
	case runErr != nil:
		// One line per failure. The API server refuses a message over 32768 bytes, and then the
		// status, with what the run did, could not be saved at all.
		lines := strings.Split(runErr.Error(), "\n")
		if len(lines) > maxFailedNames {
			lines = append(lines[:maxFailedNames], fmt.Sprintf("and %d more", len(lines)-maxFailedNames))
		}
		setReady(wh, metav1.ConditionFalse, v1alpha1.ReasonApplyFailed, strings.Join(lines, "\n"))
		return
	case ptr.Deref(wh.Spec.DryRun, true):
		setReady(wh, metav1.ConditionTrue, v1alpha1.ReasonPreviewed, "dryRun is true, so nothing was changed")
	case wh.Spec.Undo:
		// The undo removes the hardened-by label, so its rollouts cannot be followed by it.
		setReady(wh, metav1.ConditionTrue, v1alpha1.ReasonReverted, "the operator's changes were removed")
	default:
		wh.Status.AppliedAt = &started
		// Every workload the apply changed starts a rollout.
		wh.Status.Summary.RollingOut = wh.Status.Summary.Changed
		setRolloutReady(wh, nil)
	}
	wh.Status.ObservedGeneration = wh.Generation
}

// trackRollouts counts how far the rollouts of the workloads this request changed got. They carry its
// hardenedByLabel, so every one of them is followed, not only those the status lists.
func (r *Reconciler) trackRollouts(ctx context.Context, wh *v1alpha1.WorkloadHardening) error {
	now := time.Now()
	var failed []string
	wh.Status.Summary.RollingOut = 0
	wh.Status.Summary.RolloutFailed = 0
	for _, namespace := range wh.Spec.Namespaces {
		workloads, err := r.listWorkloads(ctx, namespace, client.MatchingLabels{hardenedByLabel: wh.Name})
		if err != nil {
			return fmt.Errorf("listing workloads in %s: %w", namespace, err)
		}
		for _, w := range workloads {
			switch rolloutState(w.Object, wh.Status.AppliedAt.Time, now) {
			case rolloutProgressing:
				wh.Status.Summary.RollingOut++
			case rolloutFailed:
				wh.Status.Summary.RolloutFailed++
				failed = append(failed, fmt.Sprintf("%s %s/%s", w.kind, namespace, w.GetName()))
			}
		}
	}
	setRolloutReady(wh, failed)
	return nil
}

// setRolloutReady sets Ready from the rollout counts. A failed rollout shows at once, even while
// others still run.
func setRolloutReady(wh *v1alpha1.WorkloadHardening, failed []string) {
	rollingOut := wh.Status.Summary.RollingOut
	switch {
	case len(failed) > 0:
		if len(failed) > maxFailedNames {
			failed = append(failed[:maxFailedNames], fmt.Sprintf("and %d more", len(failed)-maxFailedNames))
		}
		message := fmt.Sprintf("not rolled out: %s; still rolling out: %d", strings.Join(failed, ", "), rollingOut)
		setReady(wh, metav1.ConditionFalse, v1alpha1.ReasonRolloutFailed, message)
	case rollingOut > 0:
		setReady(wh, metav1.ConditionFalse, v1alpha1.ReasonRollingOut, fmt.Sprintf("still rolling out: %d", rollingOut))
	default:
		setReady(wh, metav1.ConditionTrue, v1alpha1.ReasonApplied, "the changes were applied")
	}
}

func setReady(wh *v1alpha1.WorkloadHardening, status metav1.ConditionStatus, reason, message string) {
	meta.SetStatusCondition(&wh.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: wh.Generation,
	})
}

func summarize(results []v1alpha1.WorkloadResult) v1alpha1.HardeningSummary {
	var summary v1alpha1.HardeningSummary
	for _, result := range results {
		summary.Workloads++
		if len(result.Changes) > 0 {
			summary.Changed++
		}
		if result.Skipped != "" {
			summary.Skipped++
		}
		// Counted one by one: gosec rejects converting len() to int32 as a possible overflow.
		for range result.Findings {
			summary.Findings++
		}
	}
	return summary
}

func asStrings[T fmt.Stringer](items []T) []string {
	var lines []string
	for _, item := range items {
		lines = append(lines, item.String())
	}
	return lines
}

// SetupWithManager registers the controller. It only watches WorkloadHardenings: a run happens on
// demand, so a later change to a workload does not start one.
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.WorkloadHardening{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Complete(r)
}
