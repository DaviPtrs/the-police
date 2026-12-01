package v1alpha1

import (
	"context"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Basic behaviour: the expected path of each function.

func TestHardeningRejectsInvalidSpec(t *testing.T) {
	tests := []struct {
		name    string
		spec    WorkloadHardeningSpec
		wantErr string
	}{
		{name: "no-namespaces", spec: WorkloadHardeningSpec{Namespaces: []string{}}, wantErr: "spec.namespaces"},
		{name: "unknown-mode", spec: WorkloadHardeningSpec{Namespaces: []string{"tenant-a"}, Mode: "Yolo"}, wantErr: "spec.mode"},
		{name: "invalid-namespace", spec: WorkloadHardeningSpec{Namespaces: []string{"Tenant_A"}}, wantErr: "spec.namespaces[0]"},
		{name: "repeated-namespace", spec: WorkloadHardeningSpec{Namespaces: []string{"tenant-a", "tenant-a"}}, wantErr: "spec.namespaces[1]"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			wh := &WorkloadHardening{ObjectMeta: metav1.ObjectMeta{Name: tt.name}, Spec: tt.spec}

			err := k8sClient.Create(context.Background(), wh)

			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Create() error = %v, want a validation error on %s", err, tt.wantErr)
			}
		})
	}
}

// The name goes into the the-police.io/hardened-by label of each workload the request changes, and a
// label value holds at most 63 characters.
func TestHardeningNameFitsInALabel(t *testing.T) {
	ctx := context.Background()
	spec := WorkloadHardeningSpec{Namespaces: []string{"tenant-a"}}

	fits := &WorkloadHardening{ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("a", 63)}, Spec: spec}
	if err := k8sClient.Create(ctx, fits); err != nil {
		t.Errorf("Create() with a 63-character name: %v", err)
	}

	tooLong := &WorkloadHardening{ObjectMeta: metav1.ObjectMeta{Name: strings.Repeat("b", 64)}, Spec: spec}
	if err := k8sClient.Create(ctx, tooLong); err == nil || !strings.Contains(err.Error(), "at most 63 characters") {
		t.Errorf("Create() with a 64-character name: error = %v, want it rejected", err)
	}
}

// Tricky cases: edges that are easy to get wrong. The comment above each test says why.

// A client that leaves mode and dryRun out must get the mildest request: Safe, and only a preview.
func TestHardeningDefaultsToSafePreview(t *testing.T) {
	ctx := context.Background()
	wh := &WorkloadHardening{
		ObjectMeta: metav1.ObjectMeta{Name: "defaults"},
		Spec:       WorkloadHardeningSpec{Namespaces: []string{"tenant-a"}},
	}
	if err := k8sClient.Create(ctx, wh); err != nil {
		t.Fatal(err)
	}

	var got WorkloadHardening
	if err := k8sClient.Get(ctx, client.ObjectKey{Name: "defaults"}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.Mode != ModeSafe {
		t.Errorf("spec.mode = %q, want %q", got.Spec.Mode, ModeSafe)
	}
	if got.Spec.DryRun == nil || !*got.Spec.DryRun {
		t.Errorf("spec.dryRun = %v, want true", got.Spec.DryRun)
	}
}

// dryRun false must survive the API server's default of true, or a request could never apply. It
// is why the field is a pointer: Go leaves a plain false bool out, and the server would default it.
func TestHardeningDryRunFalseIsKept(t *testing.T) {
	ctx := context.Background()
	wh := &WorkloadHardening{
		ObjectMeta: metav1.ObjectMeta{Name: "apply"},
		Spec:       WorkloadHardeningSpec{Namespaces: []string{"tenant-a"}, DryRun: ptr.To(false)},
	}
	if err := k8sClient.Create(ctx, wh); err != nil {
		t.Fatal(err)
	}

	var got WorkloadHardening
	if err := k8sClient.Get(ctx, client.ObjectKey{Name: "apply"}, &got); err != nil {
		t.Fatal(err)
	}
	if got.Spec.DryRun == nil || *got.Spec.DryRun {
		t.Errorf("spec.dryRun = %v, want false", got.Spec.DryRun)
	}
}
