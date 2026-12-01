package hardening

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// originalsAnnotation keeps the values RestrictedOverwrite replaced, so an undo can set them back.
const originalsAnnotation = "the-police.io/originals"

// originals are the values RestrictedOverwrite replaced, by container name and field path.
type originals map[string]map[string]any

// readOriginals reads the annotation from the fields the operator owns. Whoever can edit the workload
// can write the annotation, but then it is theirs, and an undo must not apply their values as the
// operator.
func readOriginals(owned map[string]any) (originals, error) {
	saved := originals{}
	data, found, err := unstructured.NestedString(owned, "metadata", "annotations", originalsAnnotation)
	if err != nil || !found {
		return saved, err
	}
	if err := json.Unmarshal([]byte(data), &saved); err != nil {
		return nil, fmt.Errorf("reading the %s annotation: %w", originalsAnnotation, err)
	}
	return saved, nil
}

// recordOriginals adds to the apply the annotation with the values the plan replaces. Only values set
// on the container itself are kept: a value the container inherits from the pod comes back once the
// operator's field is gone. Values saved by earlier runs stay; when someone set a field again and the
// plan replaces it once more, the newer value is the one an undo puts back.
func recordOriginals(object map[string]any, spec corev1.PodSpec, plan Plan) error {
	saved, err := readOriginals(object)
	if err != nil {
		return err
	}
	containers := map[string]corev1.Container{}
	for _, c := range slices.Concat(spec.InitContainers, spec.Containers) {
		containers[c.Name] = c
	}

	for _, change := range plan.Changes {
		if change.Original == "" {
			continue
		}
		container := containers[change.Container]
		live, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&container)
		if err != nil {
			return err
		}
		value, found, err := unstructured.NestedFieldCopy(live, strings.Split(change.Field, ".")...)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		if saved[change.Container] == nil {
			saved[change.Container] = map[string]any{}
		}
		saved[change.Container][change.Field] = value
	}

	if len(saved) == 0 {
		return nil
	}
	data, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	return unstructured.SetNestedField(object, string(data), "metadata", "annotations", originalsAnnotation)
}

// buildUndo returns the apply that removes every field the operator set on a workload, except the
// values RestrictedOverwrite replaced, which it sets back. It also lists what changes, for the status.
//
// The API server removes the owner's fields an apply leaves out, so one apply that holds only the
// originals does both: one rollout, and never a state the API server rejects, such as privileged
// next to the operator's allowPrivilegeEscalation=false.
func buildUndo(workload client.Object, spec corev1.PodSpec) (*unstructured.Unstructured, []string, error) {
	owned, err := extract(workload)
	if err != nil {
		return nil, nil, err
	}
	ownedObject, err := runtime.DefaultUnstructuredConverter.ToUnstructured(owned)
	if err != nil {
		return nil, nil, err
	}
	saved, err := readOriginals(ownedObject)
	if err != nil {
		return nil, nil, err
	}
	saved, err = stillOwned(ownedObject, spec, saved)
	if err != nil {
		return nil, nil, err
	}

	// No resourceVersion, unlike an apply: the controller's status updates change it during a
	// rollout, which is when an undo is needed, and an undo only drops fields or puts saved ones back.
	apply := &unstructured.Unstructured{Object: map[string]any{"apiVersion": ownedObject["apiVersion"], "kind": ownedObject["kind"]}}
	apply.SetNamespace(workload.GetNamespace())
	apply.SetName(workload.GetName())
	if err := restoreContainers(apply.Object, "initContainers", spec.InitContainers, saved); err != nil {
		return nil, nil, err
	}
	if err := restoreContainers(apply.Object, "containers", spec.Containers, saved); err != nil {
		return nil, nil, err
	}
	lines, err := undone(ownedObject, saved)
	return apply, lines, err
}

// stillOwned keeps the saved values of the fields the operator still owns. A field someone set again
// since is theirs: putting the old value back would overwrite their choice, and the API server would
// refuse it as a conflict. Such a field is set on the workload but not among the operator's fields.
// An empty list, as capabilities.add after an overwrite, is in neither, and is still the operator's.
func stillOwned(owned map[string]any, spec corev1.PodSpec, saved originals) (originals, error) {
	ownedContainers := map[string]map[string]any{}
	for _, field := range []string{"initContainers", "containers"} {
		containers, _, err := unstructured.NestedSlice(owned, "spec", "template", "spec", field)
		if err != nil {
			return nil, err
		}
		for _, item := range containers {
			if container, ok := item.(map[string]any); ok {
				name, _ := container["name"].(string)
				ownedContainers[name] = container
			}
		}
	}

	kept := originals{}
	for _, c := range slices.Concat(spec.InitContainers, spec.Containers) {
		live, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&c)
		if err != nil {
			return nil, err
		}
		for path, value := range saved[c.Name] {
			keys := strings.Split(path, ".")
			_, ownedSet, _ := unstructured.NestedFieldNoCopy(ownedContainers[c.Name], keys...)
			_, liveSet, _ := unstructured.NestedFieldNoCopy(live, keys...)
			if liveSet && !ownedSet {
				continue
			}
			if kept[c.Name] == nil {
				kept[c.Name] = map[string]any{}
			}
			kept[c.Name][path] = value
		}
	}
	return kept, nil
}

// restoreContainers puts the saved originals in the undo, in the workload's container order.
func restoreContainers(object map[string]any, field string, live []corev1.Container, saved originals) error {
	var containers []any
	for _, c := range live {
		values, ok := saved[c.Name]
		if !ok {
			continue
		}
		entry := map[string]any{"name": c.Name}
		for path, value := range values {
			if err := unstructured.SetNestedField(entry, value, strings.Split(path, ".")...); err != nil {
				return err
			}
		}
		containers = append(containers, entry)
	}
	if len(containers) == 0 {
		return nil
	}
	return unstructured.SetNestedSlice(object, containers, "spec", "template", "spec", field)
}

// undone lists what an undo does to each container: a field the operator set is unset, unless it held
// a replaced value, which is set back.
func undone(owned map[string]any, saved originals) ([]string, error) {
	var lines []string
	for _, field := range []string{"initContainers", "containers"} {
		containers, _, err := unstructured.NestedSlice(owned, "spec", "template", "spec", field)
		if err != nil {
			return nil, err
		}
		for _, item := range containers {
			container, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := container["name"].(string)
			for _, l := range leaves(container, "") {
				if _, restored := saved[name][l.path]; !restored {
					lines = append(lines, fmt.Sprintf("%s: %s unset (was %v)", name, l.path, l.value))
				}
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(saved)) {
		for _, path := range slices.Sorted(maps.Keys(saved[name])) {
			lines = append(lines, fmt.Sprintf("%s: %s = %v (restored)", name, path, saved[name][path]))
		}
	}
	return lines, nil
}

type leaf struct {
	path  string
	value any
}

// leaves walks a container's fields down to their values, in a stable order, as dotted paths such as
// securityContext.capabilities.drop. The name identifies the container, so it is not a field here.
func leaves(fields map[string]any, prefix string) []leaf {
	var found []leaf
	for _, key := range slices.Sorted(maps.Keys(fields)) {
		if prefix == "" && key == "name" {
			continue
		}
		if child, ok := fields[key].(map[string]any); ok {
			found = append(found, leaves(child, prefix+key+".")...)
			continue
		}
		found = append(found, leaf{path: prefix + key, value: fields[key]})
	}
	return found
}
