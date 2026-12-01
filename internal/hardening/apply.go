package hardening

import (
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	appsv1ac "k8s.io/client-go/applyconfigurations/apps/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// fieldOwner is the field manager of every field hardening sets. The workload's managedFields
	// show which fields it set.
	fieldOwner = "the-police"
	// hardenedByLabel names the WorkloadHardening that last changed a workload. Rollouts are
	// followed by it, and it lists everything a request changed: kubectl get deploy -A -l <label>=<name>.
	hardenedByLabel = "the-police.io/hardened-by"
)

// buildApply returns the server-side apply request that adds a plan to a workload, and labels the
// workload with the WorkloadHardening that changed it.
//
// An apply must list every field its owner still wants, because the API server removes the owner's
// fields that the apply leaves out. So the request starts from the fields the operator set in earlier
// runs and adds the plan. It is built as plain JSON: the typed apply configurations leave empty lists
// out, and only an empty list removes the capabilities someone else added.
func buildApply(workload client.Object, spec corev1.PodSpec, plan Plan, hardenedBy string) (*unstructured.Unstructured, error) {
	owned, err := extract(workload)
	if err != nil {
		return nil, err
	}
	object, err := runtime.DefaultUnstructuredConverter.ToUnstructured(owned)
	if err != nil {
		return nil, err
	}
	if err := overlayContainers(object, "initContainers", spec.InitContainers, plan.InitContainers); err != nil {
		return nil, err
	}
	if err := overlayContainers(object, "containers", spec.Containers, plan.Containers); err != nil {
		return nil, err
	}
	// On the workload's own metadata, outside the pod template, so it starts no rollout.
	if err := unstructured.SetNestedField(object, hardenedBy, "metadata", "labels", hardenedByLabel); err != nil {
		return nil, err
	}
	if err := recordOriginals(object, workload, spec, plan); err != nil {
		return nil, err
	}

	apply := &unstructured.Unstructured{Object: object}
	// The plan was made from this version of the workload. If it changed since, for example to an
	// image that runs as root, the API server refuses the apply with a conflict.
	apply.SetResourceVersion(workload.GetResourceVersion())
	return apply, nil
}

// extract returns the fields of the workload that the operator set before.
func extract(workload client.Object) (any, error) {
	switch w := workload.(type) {
	case *appsv1.Deployment:
		return appsv1ac.ExtractDeployment(w, fieldOwner)
	case *appsv1.StatefulSet:
		return appsv1ac.ExtractStatefulSet(w, fieldOwner)
	case *appsv1.DaemonSet:
		return appsv1ac.ExtractDaemonSet(w, fieldOwner)
	default:
		return nil, fmt.Errorf("unsupported workload type %T", workload)
	}
}

// overlayContainers adds the planned fields to the containers the operator already owns. The list
// keeps the workload's container order: server-side apply reorders a list to match the request, and
// init containers run in that order.
func overlayContainers(object map[string]any, field string, live []corev1.Container, plans map[string]ContainerPlan) error {
	path := []string{"spec", "template", "spec", field}
	owned, _, err := unstructured.NestedSlice(object, path...)
	if err != nil {
		return err
	}

	var containers []any
	for _, container := range live {
		entry := ownedContainer(owned, container.Name)
		plan, planned := plans[container.Name]
		if entry == nil && !planned {
			continue
		}
		if entry == nil {
			entry = map[string]any{"name": container.Name}
		}
		if planned {
			if err := addPlan(entry, plan); err != nil {
				return err
			}
		}
		containers = append(containers, entry)
	}

	if len(containers) == 0 {
		return nil
	}
	return unstructured.SetNestedSlice(object, containers, path...)
}

// ownedContainer returns the operator's fields on the named container, or nil when it owns none.
func ownedContainer(owned []any, name string) map[string]any {
	for _, item := range owned {
		if container, ok := item.(map[string]any); ok && container["name"] == name {
			return container
		}
	}
	return nil
}

// addPlan sets the planned fields on one container of the request.
func addPlan(container map[string]any, plan ContainerPlan) error {
	security, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&plan.SecurityContext)
	if err != nil {
		return err
	}
	if capabilities := plan.SecurityContext.Capabilities; capabilities != nil && capabilities.Add != nil {
		// Written by hand because the conversion leaves an empty list out.
		add := make([]string, 0, len(capabilities.Add))
		for _, capability := range capabilities.Add {
			add = append(add, string(capability))
		}
		if err := unstructured.SetNestedStringSlice(security, add, "capabilities", "add"); err != nil {
			return err
		}
	}
	if len(security) > 0 {
		merge(container, map[string]any{"securityContext": security})
	}

	if len(plan.Requests) > 0 {
		resources, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&corev1.ResourceRequirements{Requests: plan.Requests})
		if err != nil {
			return err
		}
		merge(container, map[string]any{"resources": resources})
	}
	return nil
}

// merge copies src into dst. Where both hold a map under the same key, it merges the two maps.
func merge(dst, src map[string]any) {
	for key, value := range src {
		srcMap, srcIsMap := value.(map[string]any)
		dstMap, dstIsMap := dst[key].(map[string]any)
		if srcIsMap && dstIsMap {
			merge(dstMap, srcMap)
			continue
		}
		dst[key] = value
	}
}
