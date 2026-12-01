package hardening

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/DaviPtrs/the-police/internal/config"
)

const (
	// optOutLabel set to "true" on a namespace or a workload keeps hardening away from it.
	optOutLabel = "the-police.io/skip-hardening"
	// argoCDAnnotation is how Argo CD tracks the resources it manages, by default since Argo CD 3.0.
	argoCDAnnotation = "argocd.argoproj.io/tracking-id"
	// fluxLabel is set by Flux on every resource a Kustomization applies.
	fluxLabel = "kustomize.toolkit.fluxcd.io/name"
)

// skipReason says why hardening must leave a workload alone, or returns "" when it may harden it.
// The first reason found wins: protected namespace, opt-out, GitOps, another controller, then a Windows
// pod. A workload from Git is fixed in Git, since a live patch would drift from it. Argo CD's older
// label tracking is not detected: its app.kubernetes.io/instance label is also set by every Helm chart.
// A workload that another controller, such as an operator, writes would get its template back on that
// controller's next run. The API server refuses the Linux settings on a Windows pod, so one such
// workload would fail every run.
func skipReason(cfg config.Config, namespace *corev1.Namespace, workload metav1.Object, spec corev1.PodSpec) string {
	owner := metav1.GetControllerOf(workload)
	switch {
	case cfg.IsProtected(namespace.Name):
		return "protected namespace"
	case namespace.Labels[optOutLabel] == "true":
		return "namespace opted out with " + optOutLabel
	case workload.GetLabels()[optOutLabel] == "true":
		return "workload opted out with " + optOutLabel
	case workload.GetAnnotations()[argoCDAnnotation] != "":
		return "managed by Argo CD, change it in Git"
	case workload.GetLabels()[fluxLabel] != "":
		return "managed by Flux, change it in Git"
	case owner != nil:
		return "managed by " + owner.Kind + " " + owner.Name + ", change it there"
	case spec.OS != nil && spec.OS.Name == corev1.Windows:
		return "Windows pods cannot take the restricted profile's Linux settings"
	default:
		return ""
	}
}
