package hardening

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/utils/ptr"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
)

var defaults = corev1.ResourceList{
	corev1.ResourceCPU:    resource.MustParse("100m"),
	corev1.ResourceMemory: resource.MustParse("128Mi"),
}

// Basic behaviour: the expected path of each function.

func TestPlanSecurityContext(t *testing.T) {
	nonRoot := map[string]Identity{"app": {UID: 1000, GID: 3000}}
	root := map[string]Identity{"app": {UID: 0, GID: 0}}
	insecure := func() *corev1.SecurityContext {
		return &corev1.SecurityContext{
			Privileged:               ptr.To(true),
			AllowPrivilegeEscalation: ptr.To(true),
			RunAsNonRoot:             ptr.To(false),
			SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined},
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"NET_RAW"},
				Add:  []corev1.Capability{"NET_ADMIN", "NET_BIND_SERVICE"},
			},
		}
	}

	tests := []struct {
		name         string
		mode         v1alpha1.Mode
		identities   map[string]Identity
		pod          *corev1.PodSecurityContext
		security     *corev1.SecurityContext
		wantChanges  []string
		wantFindings []string
	}{
		// Basic behaviour.
		{
			name:       "safe mode, the pods run as non-root: everything is set",
			mode:       v1alpha1.ModeSafe,
			identities: nonRoot,
			wantChanges: []string{
				"app: securityContext.seccompProfile.type = RuntimeDefault",
				"app: securityContext.allowPrivilegeEscalation = false",
				"app: securityContext.runAsNonRoot = true",
				"app: securityContext.runAsUser = 1000",
				"app: securityContext.runAsGroup = 3000",
				"app: securityContext.capabilities.drop = [ALL]",
			},
		},
		{
			name:       "safe mode, the pods run as root: only what cannot break them",
			mode:       v1alpha1.ModeSafe,
			identities: root,
			wantChanges: []string{
				"app: securityContext.seccompProfile.type = RuntimeDefault",
				"app: securityContext.allowPrivilegeEscalation = false",
			},
			wantFindings: []string{"RunsAsRoot"},
		},
		{
			name:       "safe mode, no pod reports its user",
			mode:       v1alpha1.ModeSafe,
			identities: nil,
			wantChanges: []string{
				"app: securityContext.seccompProfile.type = RuntimeDefault",
				"app: securityContext.allowPrivilegeEscalation = false",
			},
			wantFindings: []string{"UnknownUser"},
		},
		{
			name:       "restricted mode, the pods run as root: set anyway and reported",
			mode:       v1alpha1.ModeRestricted,
			identities: root,
			wantChanges: []string{
				"app: securityContext.seccompProfile.type = RuntimeDefault",
				"app: securityContext.allowPrivilegeEscalation = false",
				"app: securityContext.runAsNonRoot = true",
				"app: securityContext.capabilities.drop = [ALL]",
			},
			wantFindings: []string{"WillNotStart"},
		},
		{
			name:       "restricted mode, no pod reports its user",
			mode:       v1alpha1.ModeRestricted,
			identities: nil,
			wantChanges: []string{
				"app: securityContext.seccompProfile.type = RuntimeDefault",
				"app: securityContext.allowPrivilegeEscalation = false",
				"app: securityContext.runAsNonRoot = true",
				"app: securityContext.capabilities.drop = [ALL]",
			},
			wantFindings: []string{"MayNotStart"},
		},
		{
			name:        "restricted mode only reports insecure values that are set explicitly",
			mode:        v1alpha1.ModeRestricted,
			identities:  nonRoot,
			security:    insecure(),
			wantChanges: nil,
			wantFindings: []string{
				"SeccompUnconfined", "Privileged", "AllowPrivilegeEscalation", "RunAsNonRootFalse",
				"CapabilitiesNotDropped", "CapabilitiesAdded",
			},
		},
		{
			name:       "restricted overwrite replaces them and records the originals",
			mode:       v1alpha1.ModeRestrictedOverwrite,
			identities: nonRoot,
			security:   insecure(),
			wantChanges: []string{
				"app: securityContext.seccompProfile.type = RuntimeDefault (was Unconfined)",
				"app: securityContext.privileged = false (was true)",
				"app: securityContext.allowPrivilegeEscalation = false (was true)",
				"app: securityContext.runAsNonRoot = true (was false)",
				"app: securityContext.runAsUser = 1000",
				"app: securityContext.runAsGroup = 3000",
				"app: securityContext.capabilities.drop = [ALL] (was [NET_RAW])",
				"app: securityContext.capabilities.add = [NET_BIND_SERVICE] (was [NET_ADMIN NET_BIND_SERVICE])",
			},
		},

		// Tricky cases.
		{
			name:       "runAsUser 0 is only reported, even by restricted overwrite",
			mode:       v1alpha1.ModeRestrictedOverwrite,
			identities: nil,
			security:   &corev1.SecurityContext{RunAsUser: ptr.To[int64](0)},
			wantChanges: []string{
				"app: securityContext.seccompProfile.type = RuntimeDefault",
				"app: securityContext.allowPrivilegeEscalation = false",
				"app: securityContext.runAsNonRoot = true",
				"app: securityContext.capabilities.drop = [ALL]",
			},
			wantFindings: []string{"RunAsUserZero", "WillNotStart"},
		},
		{
			name:       "settings in the pod security context count for the container",
			mode:       v1alpha1.ModeSafe,
			identities: nonRoot,
			pod: &corev1.PodSecurityContext{
				RunAsNonRoot:   ptr.To(true),
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			wantChanges: []string{
				"app: securityContext.allowPrivilegeEscalation = false",
				"app: securityContext.capabilities.drop = [ALL]",
			},
		},
		{
			name:       "adding CAP_SYS_ADMIN keeps allowPrivilegeEscalation unset, as the API server requires",
			mode:       v1alpha1.ModeSafe,
			identities: nonRoot,
			security:   &corev1.SecurityContext{Capabilities: &corev1.Capabilities{Add: []corev1.Capability{"CAP_SYS_ADMIN"}}},
			wantChanges: []string{
				"app: securityContext.seccompProfile.type = RuntimeDefault",
				"app: securityContext.runAsNonRoot = true",
				"app: securityContext.runAsUser = 1000",
				"app: securityContext.runAsGroup = 3000",
				"app: securityContext.capabilities.drop = [ALL]",
			},
			wantFindings: []string{"CapabilitiesAdded"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pod := tt.pod
			if pod == nil {
				pod = &corev1.PodSecurityContext{}
			}

			p := planContainer(quiet("app", tt.security), pod, tt.identities, tt.mode, defaults)

			if diff := cmp.Diff(tt.wantChanges, asStrings(p.changes), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("changes mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantFindings, findingCodes(p.findings), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("findings mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestPlanPodSpec(t *testing.T) {
	hardened := &corev1.SecurityContext{
		RunAsNonRoot:             ptr.To(true),
		AllowPrivilegeEscalation: ptr.To(false),
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
	spec := corev1.PodSpec{
		HostNetwork: true,
		Volumes: []corev1.Volume{{
			Name:         "docker",
			VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/docker.sock"}},
		}},
		InitContainers: []corev1.Container{quiet("init", nil)},
		Containers:     []corev1.Container{quiet("app", hardened)},
	}
	identities := map[string]Identity{"init": {UID: 1000, GID: 1000}, "app": {UID: 1000, GID: 1000}}

	plan := planPodSpec(spec, identities, v1alpha1.ModeSafe, defaults)

	// The init container gets the same treatment, and this is exactly what the apply will set.
	want := ContainerPlan{SecurityContext: corev1.SecurityContext{
		SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		AllowPrivilegeEscalation: ptr.To(false),
		RunAsNonRoot:             ptr.To(true),
		RunAsUser:                ptr.To[int64](1000),
		RunAsGroup:               ptr.To[int64](1000),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}}
	if diff := cmp.Diff(want, plan.InitContainers["init"]); diff != "" {
		t.Errorf("init container plan mismatch (-want +got):\n%s", diff)
	}
	if _, ok := plan.Containers["app"]; ok {
		t.Error("a container with nothing to change is in the plan")
	}
	if diff := cmp.Diff([]string{"HostNetwork", "HostPath"}, findingCodes(plan.Findings)); diff != "" {
		t.Errorf("pod findings mismatch (-want +got):\n%s", diff)
	}
}

// Tricky cases: edges that are easy to get wrong. The comment above each test says why.

// Requests are filled only where the API server would not fill them. A container with a limit and
// no request gets the limit as its request, so a default there could exceed the limit or change the
// pod's QoS class.
func TestPlanRequests(t *testing.T) {
	tests := []struct {
		name         string
		resources    corev1.ResourceRequirements
		wantChanges  []string
		wantFindings []string
	}{
		{
			name:         "missing requests get the defaults, and missing limits are reported",
			resources:    corev1.ResourceRequirements{},
			wantChanges:  []string{"app: resources.requests.cpu = 100m", "app: resources.requests.memory = 128Mi"},
			wantFindings: []string{"NoCPULimit", "NoMemoryLimit"},
		},
		{
			// The tricky case. The API server copies a limit into a missing request, so a default
			// could end up above the limit, which is rejected, or turn a Guaranteed pod Burstable.
			name: "a limit without a request is left alone",
			resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("50m"),
				corev1.ResourceMemory: resource.MustParse("64Mi"),
			}},
			wantChanges:  nil,
			wantFindings: nil,
		},
		{
			name:         "a request that is set is kept",
			resources:    corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("250m")}},
			wantChanges:  []string{"app: resources.requests.memory = 128Mi"},
			wantFindings: []string{"NoCPULimit", "NoMemoryLimit"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &containerPlanner{name: "app"}
			p.planRequests(tt.resources, defaults)

			if diff := cmp.Diff(tt.wantChanges, asStrings(p.changes), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("changes mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantFindings, findingCodes(p.findings), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("findings mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// The evidence behind Safe mode: a container counts as non-root only when every pod reports the same
// user for it. Pods that disagree, as in the middle of a rollout to another image, give none.
func TestObservedIdentities(t *testing.T) {
	tests := []struct {
		name string
		pods []corev1.Pod
		want map[string]Identity
	}{
		{
			name: "every pod reports the same user",
			pods: []corev1.Pod{podReporting(runningAs("app", 1000)), podReporting(runningAs("app", 1000))},
			want: map[string]Identity{"app": {UID: 1000, GID: 1000}},
		},
		{
			name: "pods disagree, as in the middle of a rollout",
			pods: []corev1.Pod{podReporting(runningAs("app", 1000)), podReporting(runningAs("app", 0))},
			want: nil,
		},
		{
			name: "a pod does not report the user",
			pods: []corev1.Pod{podReporting(runningAs("app", 1000)), podReporting(corev1.ContainerStatus{Name: "app"})},
			want: nil,
		},
		{
			name: "init containers count",
			pods: []corev1.Pod{{Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{runningAs("init", 1000)}}}},
			want: map[string]Identity{"init": {UID: 1000, GID: 1000}},
		},
		{
			name: "no pods",
			pods: nil,
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := observedIdentities(tt.pods)
			if diff := cmp.Diff(tt.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("observedIdentities() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// quiet returns a container that already has requests, limits and a read-only root filesystem, so
// each case only sees what it is about.
func quiet(name string, security *corev1.SecurityContext) corev1.Container {
	if security == nil {
		security = &corev1.SecurityContext{}
	}
	security.ReadOnlyRootFilesystem = ptr.To(true)
	return corev1.Container{
		Name:            name,
		SecurityContext: security,
		Resources: corev1.ResourceRequirements{
			Requests: defaults,
			Limits: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("500m"),
				corev1.ResourceMemory: resource.MustParse("128Mi"),
			},
		},
	}
}

func runningAs(container string, uid int64) corev1.ContainerStatus {
	return corev1.ContainerStatus{
		Name: container,
		User: &corev1.ContainerUser{Linux: &corev1.LinuxContainerUser{UID: uid, GID: uid}},
	}
}

func podReporting(statuses ...corev1.ContainerStatus) corev1.Pod {
	return corev1.Pod{Status: corev1.PodStatus{ContainerStatuses: statuses}}
}

func findingCodes(findings []Finding) []string {
	var codes []string
	for _, f := range findings {
		codes = append(codes, f.Code)
	}
	return codes
}
