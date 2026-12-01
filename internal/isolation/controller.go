package isolation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/utils/ptr"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	policyv1beta1 "sigs.k8s.io/network-policy-api/apis/v1beta1"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
	"github.com/DaviPtrs/the-police/internal/config"
)

// namespaceRetryInterval is how long a reconcile waits before it looks again for a namespace that does
// not exist.
const namespaceRetryInterval = 30 * time.Second

// Reconciler keeps the ClusterNetworkPolicies of each NetworkIsolation in line with its spec.
type Reconciler struct {
	client.Client
	Config   config.Config
	Recorder events.EventRecorder

	// Enforcer is the DaemonSet of the agent that enforces ClusterNetworkPolicies on every node.
	Enforcer types.NamespacedName
}

// Every read goes through the cache, which needs list and watch, not get.
// +kubebuilder:rbac:groups=the-police.io,resources=networkisolations,verbs=list;watch
// +kubebuilder:rbac:groups=the-police.io,resources=networkisolations/status,verbs=patch
// +kubebuilder:rbac:groups=the-police.io,resources=networkisolations/finalizers,verbs=update
// +kubebuilder:rbac:groups=policy.networking.k8s.io,resources=clusternetworkpolicies,verbs=list;watch;create;update;delete
// +kubebuilder:rbac:groups=apps,resources=daemonsets,verbs=list;watch
// +kubebuilder:rbac:groups="",resources=pods,verbs=list;watch
// +kubebuilder:rbac:groups="",resources=services,verbs=list;watch
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=list;watch
// +kubebuilder:rbac:groups="",resources=pods/eviction,verbs=create
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile applies or deletes the policies of one NetworkIsolation, evicts its pods when asked, and
// reports the outcome in its Ready condition.
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	var iso v1alpha1.NetworkIsolation
	if err := r.Get(ctx, req.NamespacedName, &iso); err != nil {
		if apierrors.IsNotFound(err) {
			forgetIsolation(req.Name)
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !iso.DeletionTimestamp.IsZero() {
		// The garbage collector deletes or orphans the policies. Writing them now would undo its work.
		return ctrl.Result{}, nil
	}
	base := iso.DeepCopy()

	result, enforceErr := r.enforce(ctx, &iso)
	ready := meta.FindStatusCondition(iso.Status.Conditions, v1alpha1.ConditionReady)
	if !ptr.Deref(iso.Spec.Enabled, true) {
		// Turned off on purpose, so nothing is missing: an alert on 0 would page for it.
		isolationReady.DeleteLabelValues(iso.Name)
	} else if ready != nil {
		enforced := 0.0
		if ready.Status == metav1.ConditionTrue {
			enforced = 1
		}
		isolationReady.WithLabelValues(iso.Name).Set(enforced)
	}
	// Errors are logged by controller-runtime; this records the decisions that are not errors.
	if enforceErr == nil {
		log.FromContext(ctx).V(1).Info("Decided", "ready", ready.Status, "reason", ready.Reason, "message", ready.Message, "requeueAfter", result.RequeueAfter)
	}

	// Only the status error is returned here: joined with a terminal error, it would never be retried.
	if err := r.patchStatus(ctx, base, &iso); err != nil {
		return ctrl.Result{}, err
	}
	return result, enforceErr
}

// enforce does the work of one reconcile, sets the Ready condition that describes the result and
// says when to run again.
func (r *Reconciler) enforce(ctx context.Context, iso *v1alpha1.NetworkIsolation) (ctrl.Result, error) {
	// Turning an isolation off always works, even when its spec is invalid or a namespace is protected.
	if !ptr.Deref(iso.Spec.Enabled, true) {
		if err := r.deletePolicies(ctx, iso); err != nil {
			return ctrl.Result{}, err
		}
		setReady(iso, metav1.ConditionFalse, v1alpha1.ReasonDisabled, "spec.enabled is false, the policies are deleted")
		meta.RemoveStatusCondition(&iso.Status.Conditions, v1alpha1.ConditionExposed)
		return ctrl.Result{}, nil
	}

	// Policies already applied are kept on the errors below: a bad edit must not lift a running isolation.
	if err := validateSpec(iso.Spec); err != nil {
		setReady(iso, metav1.ConditionFalse, v1alpha1.ReasonInvalidSpec, err.Error())
		return ctrl.Result{}, reconcile.TerminalError(err)
	}
	for _, namespace := range []string{iso.Spec.A.Namespace, iso.Spec.B.Namespace} {
		if r.Config.IsProtected(namespace) {
			message := fmt.Sprintf("namespace %s is protected by the operator config", namespace)
			setReady(iso, metav1.ConditionFalse, v1alpha1.ReasonProtectedNamespace, message)
			return ctrl.Result{}, reconcile.TerminalError(errors.New(message))
		}
	}

	if err := r.applyPolicies(ctx, iso); err != nil {
		setReady(iso, metav1.ConditionFalse, v1alpha1.ReasonApplyFailed, err.Error())
		return ctrl.Result{}, err
	}

	exposing, err := r.nodePortExposure(ctx, iso)
	if err != nil {
		return ctrl.Result{}, err
	}
	setExposed(iso, exposing)

	missing, err := r.missingNamespaces(ctx, iso)
	if err != nil {
		return ctrl.Result{}, err
	}
	if len(missing) > 0 {
		message := fmt.Sprintf("namespace %s does not exist, so its side selects no pods", strings.Join(missing, " and "))
		setReady(iso, metav1.ConditionFalse, v1alpha1.ReasonNamespaceNotFound, message)
		return ctrl.Result{RequeueAfter: namespaceRetryInterval}, nil
	}

	available, err := r.enforcerAvailable(ctx)
	if err != nil {
		return ctrl.Result{}, err
	}
	if !available {
		message := fmt.Sprintf("the enforcer DaemonSet %s is not available on every node", r.Enforcer)
		setReady(iso, metav1.ConditionFalse, v1alpha1.ReasonEnforcerUnavailable, message)
		return ctrl.Result{}, nil
	}

	// Evicting while the agent is down on a node would let the replacement pods reconnect freely.
	held, err := r.evictIfRequested(ctx, iso)
	if err != nil {
		return ctrl.Result{}, err
	}
	if held > 0 {
		message := fmt.Sprintf("%d pods wait for eviction, held back by a PodDisruptionBudget", held)
		setReady(iso, metav1.ConditionFalse, v1alpha1.ReasonEvictionPending, message)
		return ctrl.Result{RequeueAfter: evictionRetryInterval}, nil
	}

	setReady(iso, metav1.ConditionTrue, v1alpha1.ReasonEnforced, "both policies are applied and the enforcer is available on every node")
	return ctrl.Result{}, nil
}

// validateSpec rejects what the CRD schema lets through: a selector the enforcer cannot parse, and
// both sides naming the same pods, which would cut the workload off from itself.
func validateSpec(spec v1alpha1.NetworkIsolationSpec) error {
	if _, err := metav1.LabelSelectorAsSelector(&spec.A.PodSelector); err != nil {
		return fmt.Errorf("spec.a.podSelector: %w", err)
	}
	if _, err := metav1.LabelSelectorAsSelector(&spec.B.PodSelector); err != nil {
		return fmt.Errorf("spec.b.podSelector: %w", err)
	}
	if spec.A.Namespace == spec.B.Namespace && equality.Semantic.DeepEqual(spec.A.PodSelector, spec.B.PodSelector) {
		return errors.New("spec.a and spec.b select the same pods")
	}
	return nil
}

// applyPolicies creates both policies, or updates them in place so an edited spec never leaves a
// moment without isolation.
func (r *Reconciler) applyPolicies(ctx context.Context, iso *v1alpha1.NetworkIsolation) error {
	for _, want := range desiredPolicies(iso, r.Config.Isolation.Priority) {
		policy := &policyv1beta1.ClusterNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: want.Name}}
		result, err := controllerutil.CreateOrUpdate(ctx, r.Client, policy, func() error {
			policy.Labels = want.Labels
			policy.OwnerReferences = want.OwnerReferences
			policy.Spec = want.Spec
			return nil
		})
		if err != nil {
			return fmt.Errorf("applying ClusterNetworkPolicy %s: %w", want.Name, err)
		}
		if result != controllerutil.OperationResultNone {
			log.FromContext(ctx).Info("Applied ClusterNetworkPolicy", "policy", want.Name, "operation", result)
		}
	}
	return nil
}

func (r *Reconciler) deletePolicies(ctx context.Context, iso *v1alpha1.NetworkIsolation) error {
	for _, side := range []string{"a", "b"} {
		policy := &policyv1beta1.ClusterNetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: policyName(iso, side)}}
		err := r.Delete(ctx, policy)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("deleting ClusterNetworkPolicy %s: %w", policy.Name, err)
		}
		log.FromContext(ctx).Info("Deleted ClusterNetworkPolicy", "policy", policy.Name)
	}
	return nil
}

// missingNamespaces returns the namespaces of the spec that do not exist. A side in a namespace with
// a typo selects no pods, so the isolation would block nothing while it looked enforced.
func (r *Reconciler) missingNamespaces(ctx context.Context, iso *v1alpha1.NetworkIsolation) ([]string, error) {
	var missing []string
	for _, name := range slices.Compact([]string{iso.Spec.A.Namespace, iso.Spec.B.Namespace}) {
		var namespace corev1.Namespace
		err := r.Get(ctx, client.ObjectKey{Name: name}, &namespace)
		if apierrors.IsNotFound(err) {
			missing = append(missing, name)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("getting namespace %s: %w", name, err)
		}
	}
	return missing, nil
}

// enforcerAvailable reports whether the agent runs its current version on every node. The agent lets
// traffic through when it is down, so an isolation is not Ready without it.
func (r *Reconciler) enforcerAvailable(ctx context.Context) (bool, error) {
	var ds appsv1.DaemonSet
	err := r.Get(ctx, r.Enforcer, &ds)
	if apierrors.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("getting enforcer DaemonSet %s: %w", r.Enforcer, err)
	}

	desired := ds.Status.DesiredNumberScheduled
	return ds.Status.ObservedGeneration == ds.Generation &&
		desired > 0 &&
		ds.Status.UpdatedNumberScheduled == desired &&
		ds.Status.NumberAvailable == desired, nil
}

func setReady(iso *v1alpha1.NetworkIsolation, status metav1.ConditionStatus, reason, message string) {
	iso.Status.ObservedGeneration = iso.Generation
	meta.SetStatusCondition(&iso.Status.Conditions, metav1.Condition{
		Type:               v1alpha1.ConditionReady,
		Status:             status,
		Reason:             reason,
		Message:            message,
		ObservedGeneration: iso.Generation,
	})
}

// patchStatus writes the status only when it changed, so a reconcile that changes nothing writes nothing.
func (r *Reconciler) patchStatus(ctx context.Context, base, iso *v1alpha1.NetworkIsolation) error {
	if equality.Semantic.DeepEqual(base.Status, iso.Status) {
		return nil
	}
	if err := r.Status().Patch(ctx, iso, client.MergeFrom(base)); err != nil {
		return fmt.Errorf("patching status: %w", err)
	}
	return nil
}

// SetupWithManager registers the controller. It reconciles an isolation when its spec changes, when
// one of its policies changes (so a deleted or edited policy is restored), when the enforcer
// DaemonSet changes (so Ready follows the agent), and when a Service in one of its namespaces changes
// (so Exposed follows node ports opened later).
func (r *Reconciler) SetupWithManager(mgr ctrl.Manager) error {
	isEnforcer := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return obj.GetNamespace() == r.Enforcer.Namespace && obj.GetName() == r.Enforcer.Name
	})

	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.NetworkIsolation{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&policyv1beta1.ClusterNetworkPolicy{}).
		Watches(&appsv1.DaemonSet{}, handler.EnqueueRequestsFromMapFunc(r.allIsolations), builder.WithPredicates(isEnforcer)).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(r.isolationsIn)).
		// An eviction held by a PodDisruptionBudget can keep a reconcile busy for up to about 100
		// seconds. With one worker, turning another isolation off would wait for it.
		WithOptions(controller.Options{MaxConcurrentReconciles: 4}).
		Complete(r)
}

// allIsolations queues every NetworkIsolation, since the Ready condition of each depends on the enforcer.
func (r *Reconciler) allIsolations(ctx context.Context, _ client.Object) []reconcile.Request {
	var list v1alpha1.NetworkIsolationList
	if err := r.List(ctx, &list); err != nil {
		log.FromContext(ctx).Error(err, "Failed to list NetworkIsolations after an enforcer change")
		return nil
	}

	requests := make([]reconcile.Request, 0, len(list.Items))
	for _, iso := range list.Items {
		requests = append(requests, reconcile.Request{NamespacedName: types.NamespacedName{Name: iso.Name}})
	}
	return requests
}
