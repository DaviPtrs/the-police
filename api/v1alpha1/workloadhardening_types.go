package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Mode sets how far a WorkloadHardening goes.
// +kubebuilder:validation:Enum=Safe;Restricted;RestrictedOverwrite
type Mode string

const (
	// ModeSafe fills missing fields only where the workload's running pods show the change is safe.
	ModeSafe Mode = "Safe"
	// ModeRestricted fills every missing field of the restricted Pod Security Standard.
	ModeRestricted Mode = "Restricted"
	// ModeRestrictedOverwrite also replaces insecure values that are set explicitly.
	ModeRestrictedOverwrite Mode = "RestrictedOverwrite"
)

// WorkloadHardeningSpec asks for the workloads of some namespaces to be hardened.
type WorkloadHardeningSpec struct {
	// namespaces whose Deployments, StatefulSets and DaemonSets are hardened.
	// +required
	// +listType=set
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=100
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Namespaces []string `json:"namespaces"`

	// mode sets how far the hardening goes. Safe is the default.
	// +optional
	// +kubebuilder:default=Safe
	Mode Mode `json:"mode,omitempty"`

	// A pointer: a Go client that leaves it out sends nothing, so the API server defaults it to true
	// and the mistake gives a preview, never an apply.

	// dryRun previews the changes without applying them. It is true unless set to false.
	// +optional
	// +kubebuilder:default=true
	DryRun *bool `json:"dryRun,omitempty"`

	// undo removes what the operator set on the workloads this request hardened, and puts back the
	// values that RestrictedOverwrite replaced. Like hardening, it only previews while dryRun is true.
	// +optional
	Undo bool `json:"undo,omitempty"`
}

// WorkloadHardeningStatus is the observed state of a WorkloadHardening.
type WorkloadHardeningStatus struct {
	// observedGeneration is the spec generation the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// appliedAt is when the last run applied its changes. Rollouts are tracked from then on.
	// +optional
	AppliedAt *metav1.Time `json:"appliedAt,omitempty"`

	// summary counts the results over every workload, including those beyond the workloads list.
	// +optional
	Summary HardeningSummary `json:"summary,omitzero"`

	// workloads lists the result for each workload, up to 50.
	// +optional
	// +kubebuilder:validation:MaxItems=50
	Workloads []WorkloadResult `json:"workloads,omitempty"`

	// truncated is true when there were more workloads than the workloads list holds.
	// +optional
	Truncated bool `json:"truncated,omitempty"`

	// missingNamespaces lists the namespaces of the spec that did not exist when the run happened.
	// +optional
	// +listType=set
	// +kubebuilder:validation:MaxItems=100
	MissingNamespaces []string `json:"missingNamespaces,omitempty"`

	// conditions describe the current state.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// HardeningSummary counts the results of a WorkloadHardening.
type HardeningSummary struct {
	// workloads is how many workloads were looked at.
	Workloads int32 `json:"workloads"`
	// changed is how many got changes, or would get them in a preview.
	Changed int32 `json:"changed"`
	// skipped is how many were left alone, such as those that opted out.
	Skipped int32 `json:"skipped"`
	// findings is how many issues were reported without being changed.
	Findings int32 `json:"findings"`
	// rollingOut is how many changed workloads are still rolling out.
	RollingOut int32 `json:"rollingOut"`
	// rolloutFailed is how many changed workloads did not roll out in time.
	RolloutFailed int32 `json:"rolloutFailed"`
}

// WorkloadResult is what a WorkloadHardening did, or would do, to one workload.
type WorkloadResult struct {
	// kind of the workload, such as Deployment.
	Kind string `json:"kind"`
	// namespace of the workload.
	Namespace string `json:"namespace"`
	// name of the workload.
	Name string `json:"name"`
	// changes are the fields set, or that a preview would set.
	// +optional
	Changes []string `json:"changes,omitempty"`
	// findings are issues reported but not changed.
	// +optional
	Findings []string `json:"findings,omitempty"`
	// skipped says why the workload was left alone, when it was.
	// +optional
	Skipped string `json:"skipped,omitempty"`
}

// Reasons of the Ready condition of a WorkloadHardening, besides ReasonApplyFailed.
const (
	ReasonPreviewed     = "Previewed"
	ReasonRollingOut    = "RollingOut"
	ReasonRolloutFailed = "RolloutFailed"
	ReasonApplied       = "Applied"
	ReasonReverted      = "Reverted"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=harden
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="DryRun",type=boolean,JSONPath=`.spec.dryRun`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Changed",type=integer,JSONPath=`.status.summary.changed`
// +kubebuilder:printcolumn:name="Findings",type=integer,JSONPath=`.status.summary.findings`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.size() <= 63",message="metadata.name must be at most 63 characters, so it fits in the the-police.io/hardened-by label"

// WorkloadHardening hardens the workloads of some namespaces once per spec generation: it fills
// missing security settings and resource requests, and reports what it does not change.
type WorkloadHardening struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec WorkloadHardeningSpec `json:"spec"`

	// +optional
	Status WorkloadHardeningStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// WorkloadHardeningList contains a list of WorkloadHardening.
type WorkloadHardeningList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []WorkloadHardening `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &WorkloadHardening{}, &WorkloadHardeningList{})
		return nil
	})
}
