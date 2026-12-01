package hardening

import (
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

func TestRolloutState(t *testing.T) {
	appliedAt := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	soon := appliedAt.Add(time.Minute)
	late := appliedAt.Add(rolloutDeadline + time.Second)
	rollingUpdate := func(partition int32) appsv1.StatefulSetUpdateStrategy {
		return appsv1.StatefulSetUpdateStrategy{
			Type:          appsv1.RollingUpdateStatefulSetStrategyType,
			RollingUpdate: &appsv1.RollingUpdateStatefulSetStrategy{Partition: ptr.To(partition)},
		}
	}
	onDelete := appsv1.StatefulSetUpdateStrategy{Type: appsv1.OnDeleteStatefulSetStrategyType}
	pastDeadline := []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, Status: "False", Reason: "ProgressDeadlineExceeded"}}

	tests := []struct {
		name string
		obj  client.Object
		now  time.Time
		want rolloutStatus
	}{
		// Basic behaviour.
		{
			name: "every pod of the deployment runs the new template and is available",
			obj:  deploymentWith(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 3, UpdatedReplicas: 3, AvailableReplicas: 3}),
			now:  soon,
			want: rolloutRolledOut,
		},
		{
			name: "the deployment controller has not seen the change yet",
			obj:  deploymentWith(appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 3, UpdatedReplicas: 3, AvailableReplicas: 3}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			name: "old pods of the deployment are still terminating",
			obj:  deploymentWith(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 4, UpdatedReplicas: 3, AvailableReplicas: 3}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			name: "a new pod of the deployment is not available",
			obj:  deploymentWith(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 3, UpdatedReplicas: 3, AvailableReplicas: 2}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			name: "the deployment passed its progress deadline",
			obj:  deploymentWith(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 3, UpdatedReplicas: 1, Conditions: pastDeadline}),
			now:  soon,
			want: rolloutFailed,
		},
		{
			name: "every pod of the statefulset is updated and ready",
			obj:  statefulSetWith(rollingUpdate(0), appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 3, UpdatedReplicas: 3}),
			now:  soon,
			want: rolloutRolledOut,
		},
		{
			name: "the statefulset controller has not seen the change yet",
			obj:  statefulSetWith(rollingUpdate(0), appsv1.StatefulSetStatus{ObservedGeneration: 1, ReadyReplicas: 3, UpdatedReplicas: 3}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			name: "the statefulset is still updating its pods",
			obj:  statefulSetWith(rollingUpdate(0), appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 3, UpdatedReplicas: 1}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			name: "an updated pod of the statefulset is not ready",
			obj:  statefulSetWith(rollingUpdate(0), appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 2, UpdatedReplicas: 3}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			name: "every pod of the daemonset is updated and available",
			obj:  daemonSetWith(appsv1.DaemonSetStatus{ObservedGeneration: 2, DesiredNumberScheduled: 2, UpdatedNumberScheduled: 2, NumberAvailable: 2}),
			now:  soon,
			want: rolloutRolledOut,
		},
		{
			name: "the daemonset controller has not seen the change yet",
			obj:  daemonSetWith(appsv1.DaemonSetStatus{ObservedGeneration: 1, DesiredNumberScheduled: 2, UpdatedNumberScheduled: 2, NumberAvailable: 2}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			name: "the daemonset is still updating its pods",
			obj:  daemonSetWith(appsv1.DaemonSetStatus{ObservedGeneration: 2, DesiredNumberScheduled: 2, UpdatedNumberScheduled: 1, NumberAvailable: 2}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			name: "an updated pod of the daemonset is not available",
			obj:  daemonSetWith(appsv1.DaemonSetStatus{ObservedGeneration: 2, DesiredNumberScheduled: 2, UpdatedNumberScheduled: 2, NumberAvailable: 1}),
			now:  soon,
			want: rolloutProgressing,
		},

		// Tricky cases.
		{
			// The condition is left from an earlier rollout: the controller has not seen the change yet.
			name: "a progress deadline from before the apply",
			obj:  deploymentWith(appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 3, UpdatedReplicas: 3, Conditions: pastDeadline}),
			now:  soon,
			want: rolloutProgressing,
		},
		{
			// The poll after the deadline still sees the rollout that finished just before it.
			name: "the deployment rolled out by the time the tracking ends",
			obj:  deploymentWith(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 3, UpdatedReplicas: 3, AvailableReplicas: 3}),
			now:  late,
			want: rolloutRolledOut,
		},
		{
			// A paused deployment never reaches its own progress deadline.
			name: "the deployment is not rolled out when the tracking ends",
			obj:  deploymentWith(appsv1.DeploymentStatus{ObservedGeneration: 2, Replicas: 3}),
			now:  late,
			want: rolloutFailed,
		},
		{
			// With a partition of 2, only the pod with ordinal 2 takes the new template.
			name: "the statefulset updated every pod above its partition",
			obj:  statefulSetWith(rollingUpdate(2), appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 3, UpdatedReplicas: 1}),
			now:  soon,
			want: rolloutRolledOut,
		},
		{
			// OnDelete pods take the new template only when someone deletes them.
			name: "the statefulset updates on delete and nobody deleted its pods",
			obj:  statefulSetWith(onDelete, appsv1.StatefulSetStatus{ObservedGeneration: 2, ReadyReplicas: 3, CurrentRevision: "web-1", UpdateRevision: "web-2"}),
			now:  late,
			want: rolloutFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rolloutState(tt.obj, appliedAt, tt.now); got != tt.want {
				t.Errorf("rolloutState() = %s, want %s", got, tt.want)
			}
		})
	}
}

// The workloads below are at generation 2 with 3 replicas: the apply made generation 2.
func deploymentWith(status appsv1.DeploymentStatus) *appsv1.Deployment {
	return &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Generation: 2},
		Spec:       appsv1.DeploymentSpec{Replicas: ptr.To[int32](3)},
		Status:     status,
	}
}

func statefulSetWith(strategy appsv1.StatefulSetUpdateStrategy, status appsv1.StatefulSetStatus) *appsv1.StatefulSet {
	return &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Generation: 2},
		Spec:       appsv1.StatefulSetSpec{Replicas: ptr.To[int32](3), UpdateStrategy: strategy},
		Status:     status,
	}
}

func daemonSetWith(status appsv1.DaemonSetStatus) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{Generation: 2}, Status: status}
}
