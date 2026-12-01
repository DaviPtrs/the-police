package isolation

import (
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
)

func TestPodsToEvict(t *testing.T) {
	cutoff := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	before := cutoff.Add(-time.Hour)

	terminating := testPod(corev1.PodRunning, before, "apps/v1", "ReplicaSet")
	terminating.DeletionTimestamp = &metav1.Time{Time: cutoff}

	tests := []struct {
		name string
		pod  corev1.Pod
		want string
	}{
		// Basic behaviour.
		{name: "replicaset pod", pod: testPod(corev1.PodRunning, before, "apps/v1", "ReplicaSet"), want: "evict"},
		{name: "statefulset pod", pod: testPod(corev1.PodRunning, before, "apps/v1", "StatefulSet"), want: "evict"},
		{name: "daemonset pod", pod: testPod(corev1.PodRunning, before, "apps/v1", "DaemonSet"), want: "evict"},
		{name: "job pod", pod: testPod(corev1.PodRunning, before, "batch/v1", "Job"), want: "evict"},
		{name: "pending pod", pod: testPod(corev1.PodPending, before, "apps/v1", "ReplicaSet"), want: "ignore"},
		{name: "completed job pod", pod: testPod(corev1.PodSucceeded, before, "batch/v1", "Job"), want: "ignore"},
		{name: "pod without a controller", pod: testPod(corev1.PodRunning, before, "", ""), want: "skip"},
		{name: "pod of an unknown controller", pod: testPod(corev1.PodRunning, before, "apps.kruise.io/v1alpha1", "CloneSet"), want: "skip"},

		// Tricky cases.
		// Creation timestamps have one-second precision, so a pod from the cutoff's second may predate it.
		{name: "created in the cutoff second", pod: testPod(corev1.PodRunning, cutoff, "apps/v1", "ReplicaSet"), want: "evict"},
		// Evicting the replacements on each retry would never end.
		{name: "replacement created after the cutoff", pod: testPod(corev1.PodRunning, cutoff.Add(time.Second), "apps/v1", "ReplicaSet"), want: "ignore"},
		{name: "terminating pod", pod: terminating, want: "ignore"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			evict, skipped := podsToEvict([]corev1.Pod{tt.pod}, cutoff)

			got := "ignore"
			if len(evict) == 1 {
				got = "evict"
			}
			if len(skipped) == 1 {
				got = "skip"
			}
			if got != tt.want {
				t.Errorf("podsToEvict() chose %q for the pod, want %q", got, tt.want)
			}
		})
	}
}

// testPod returns a pod in the given phase, created at the given time and controlled by the given
// owner. An empty owner kind leaves the pod without a controller.
func testPod(phase corev1.PodPhase, created time.Time, ownerAPIVersion, ownerKind string) corev1.Pod {
	pod := corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "pod", CreationTimestamp: metav1.NewTime(created)},
		Status:     corev1.PodStatus{Phase: phase},
	}
	if ownerKind != "" {
		pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: ownerAPIVersion, Kind: ownerKind, Name: "owner", Controller: ptr.To(true)}}
	}
	return pod
}
