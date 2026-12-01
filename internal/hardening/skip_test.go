package hardening

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	"github.com/DaviPtrs/the-police/internal/config"
)

func TestSkipReason(t *testing.T) {
	cfg := config.Config{ProtectedNamespaces: []string{"kube-system"}}
	optOut := map[string]string{optOutLabel: "true"}
	argoCD := map[string]string{argoCDAnnotation: "shop:apps/Deployment:shop/web"}

	tests := []struct {
		name            string
		namespace       string
		namespaceLabels map[string]string
		labels          map[string]string
		annotations     map[string]string
		owners          []metav1.OwnerReference
		spec            corev1.PodSpec
		want            string
	}{
		// Basic behaviour.
		{
			name:            "the namespace opts out",
			namespace:       "shop",
			namespaceLabels: optOut,
			annotations:     argoCD,
			want:            "namespace opted out with the-police.io/skip-hardening",
		},
		{
			name:        "Argo CD manages the workload",
			namespace:   "shop",
			annotations: argoCD,
			want:        "managed by Argo CD, change it in Git",
		},
		{
			name:      "Flux manages the workload",
			namespace: "shop",
			labels:    map[string]string{fluxLabel: "apps"},
			want:      "managed by Flux, change it in Git",
		},
		{
			name:      "an operator manages the workload",
			namespace: "shop",
			owners:    []metav1.OwnerReference{{APIVersion: "monitoring.coreos.com/v1", Kind: "Prometheus", Name: "k8s", Controller: ptr.To(true)}},
			want:      "managed by Prometheus k8s, change it there",
		},

		// Tricky cases.
		{
			name:            "a protected namespace wins over every other reason",
			namespace:       "kube-system",
			namespaceLabels: optOut,
			labels:          optOut,
			annotations:     argoCD,
			want:            "protected namespace",
		},
		{
			name:        "the workload opts out, which wins over GitOps",
			namespace:   "shop",
			labels:      optOut,
			annotations: argoCD,
			want:        "workload opted out with the-police.io/skip-hardening",
		},
		{
			name:            "the opt-out label only counts when it is true",
			namespace:       "shop",
			namespaceLabels: map[string]string{optOutLabel: "false"},
			labels:          map[string]string{optOutLabel: "false"},
			want:            "",
		},
		{
			// Argo CD's older label tracking uses this label too, but so does every Helm chart, so it
			// must not stop a Helm release from being hardened.
			name:      "a Helm release is not GitOps",
			namespace: "shop",
			labels:    map[string]string{"app.kubernetes.io/instance": "shop", "app.kubernetes.io/managed-by": "Helm"},
			want:      "",
		},
		{
			// The API server refuses the Linux settings on a Windows pod, so one such workload would fail
			// every run of the request.
			name:      "a Windows pod",
			namespace: "shop",
			spec:      corev1.PodSpec{OS: &corev1.PodOS{Name: corev1.Windows}},
			want:      "Windows pods cannot take the restricted profile's Linux settings",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			namespace := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: tt.namespace, Labels: tt.namespaceLabels}}
			workload := &metav1.ObjectMeta{Name: "web", Namespace: tt.namespace, Labels: tt.labels, Annotations: tt.annotations, OwnerReferences: tt.owners}

			if got := skipReason(cfg, namespace, workload, tt.spec); got != tt.want {
				t.Errorf("skipReason() = %q, want %q", got, tt.want)
			}
		})
	}
}
