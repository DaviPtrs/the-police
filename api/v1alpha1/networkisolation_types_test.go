package v1alpha1

import (
	"context"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func validSpec() NetworkIsolationSpec {
	return NetworkIsolationSpec{
		A: WorkloadSelector{Namespace: "tenant-a", PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "gateway"}}},
		B: WorkloadSelector{Namespace: "tenant-b", PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "dashboard"}}},
	}
}

// Basic behaviour: the expected path of each function.

func TestEnabledDefaultsToTrue(t *testing.T) {
	ctx := context.Background()
	// Unstructured, so the request really omits the field, as a YAML manifest would.
	iso := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "the-police.io/v1alpha1",
		"kind":       "NetworkIsolation",
		"metadata":   map[string]any{"name": "enabled-omitted"},
		"spec": map[string]any{
			"a": map[string]any{"namespace": "tenant-a", "podSelector": map[string]any{}},
			"b": map[string]any{"namespace": "tenant-b", "podSelector": map[string]any{}},
		},
	}}
	if err := k8sClient.Create(ctx, iso); err != nil {
		t.Fatal(err)
	}

	var got NetworkIsolation
	if err := k8sClient.Get(ctx, client.ObjectKey{Name: "enabled-omitted"}, &got); err != nil {
		t.Fatal(err)
	}
	if !got.Spec.Enabled {
		t.Error("spec.enabled should default to true when omitted")
	}
}

func TestInvalidNamespaceIsRejected(t *testing.T) {
	for _, namespace := range []string{"", "Tenant-A"} {
		iso := &NetworkIsolation{ObjectMeta: metav1.ObjectMeta{Name: "invalid-namespace"}, Spec: validSpec()}
		iso.Spec.A.Namespace = namespace

		err := k8sClient.Create(context.Background(), iso)
		if err == nil || !strings.Contains(err.Error(), "spec.a.namespace") {
			t.Errorf("Create() with namespace %q: error = %v, want a validation error on spec.a.namespace", namespace, err)
		}
	}
}

// Tricky cases: edges that are easy to get wrong. The comment above each test says why.

// The name goes into the the-police.io/isolation label of both policies, and a label value holds at
// most 63 characters. A longer name would be accepted and never enforced.
func TestIsolationNameFitsInALabel(t *testing.T) {
	ctx := context.Background()

	fits := &NetworkIsolation{ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", 63)}, Spec: validSpec()}
	if err := k8sClient.Create(ctx, fits); err != nil {
		t.Errorf("Create() with a 63-character name: %v", err)
	}

	tooLong := &NetworkIsolation{ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("b", 64)}, Spec: validSpec()}
	if err := k8sClient.Create(ctx, tooLong); err == nil || !strings.Contains(err.Error(), "at most 63 characters") {
		t.Errorf("Create() with a 64-character name: error = %v, want it rejected", err)
	}
}

// A false written by the Go client must stay false. With omitempty on the field, the client would
// drop it and the API server default would turn the isolation back on.
func TestEnabledFalseIsKept(t *testing.T) {
	ctx := context.Background()
	iso := &NetworkIsolation{ObjectMeta: metav1.ObjectMeta{Name: "enabled-false"}, Spec: validSpec()}
	iso.Spec.Enabled = false
	if err := k8sClient.Create(ctx, iso); err != nil {
		t.Fatal(err)
	}

	var got NetworkIsolation
	if err := k8sClient.Get(ctx, client.ObjectKey{Name: "enabled-false"}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.Enabled {
		t.Error("spec.enabled=false was stored as true")
	}
}
