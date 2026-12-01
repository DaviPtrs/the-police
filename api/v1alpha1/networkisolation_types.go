package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// WorkloadSelector picks one side of an isolation: a namespace and the pods selected within it.
type WorkloadSelector struct {
	// namespace holding the workload, matched by name. The name label cannot be changed, so a tenant
	// cannot move its namespace out of an isolation by relabelling it.
	// +required
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Namespace string `json:"namespace"`

	// podSelector selects the pods within the namespace. An empty selector selects every pod.
	// +required
	PodSelector metav1.LabelSelector `json:"podSelector"`

	// evictExistingPods evicts this side's pods once the isolation is enforced, so connections opened
	// before the isolation are dropped. Only pods that a controller recreates are evicted.
	// +optional
	EvictExistingPods bool `json:"evictExistingPods,omitempty"`
}

// NetworkIsolationSpec names two workloads that must not exchange any traffic.
type NetworkIsolationSpec struct {
	// a is one side of the isolation.
	// +required
	A WorkloadSelector `json:"a"`

	// b is the other side of the isolation.
	// +required
	B WorkloadSelector `json:"b"`

	// A pointer: a Go client that leaves it out sends nothing, so the API server defaults it to true,
	// and a false it sets is kept.

	// enabled turns the isolation off when false. Deleting the resource also turns it off.
	// +optional
	// +kubebuilder:default=true
	Enabled *bool `json:"enabled,omitempty"`
}

// NetworkIsolationStatus is the observed state of a NetworkIsolation.
type NetworkIsolationStatus struct {
	// observedGeneration is the spec generation the status describes.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// eviction tracks the eviction of the pods that were running when the current spec took effect.
	// +optional
	Eviction *EvictionStatus `json:"eviction,omitempty"`

	// conditions describe the current state. Ready is true when both policies exist, the enforcer is
	// available on every node and, when asked, the pods that were running before are evicted.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// EvictionStatus records the eviction of one spec generation's pods.
type EvictionStatus struct {
	// generation is the spec generation the eviction belongs to. A new generation starts a new eviction.
	// +required
	Generation int64 `json:"generation"`

	// startedAt is when the eviction began. Only pods created up to that second are evicted, so the
	// pods that replace them, which start isolated, are left alone.
	// +required
	StartedAt metav1.Time `json:"startedAt"`

	// completedAt is when the last pod was evicted. It stays empty while a PodDisruptionBudget holds
	// pods back.
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=netiso
// +kubebuilder:printcolumn:name="A",type=string,JSONPath=`.spec.a.namespace`
// +kubebuilder:printcolumn:name="B",type=string,JSONPath=`.spec.b.namespace`
// +kubebuilder:printcolumn:name="Enabled",type=boolean,JSONPath=`.spec.enabled`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Reason",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].reason`
// +kubebuilder:printcolumn:name="Exposed",type=string,JSONPath=`.status.conditions[?(@.type=="Exposed")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="self.metadata.name.size() <= 63",message="metadata.name must be at most 63 characters, so it fits in the the-police.io/isolation label"

// NetworkIsolation blocks all traffic between two workloads while it exists and is enabled.
type NetworkIsolation struct {
	metav1.TypeMeta `json:",inline"`

	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// +required
	Spec NetworkIsolationSpec `json:"spec"`

	// +optional
	Status NetworkIsolationStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// NetworkIsolationList contains a list of NetworkIsolation.
type NetworkIsolationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []NetworkIsolation `json:"items"`
}

// Condition type and reasons used in NetworkIsolation status. WorkloadHardening uses ConditionReady
// and ReasonApplyFailed too.
const (
	ConditionReady = "Ready"

	ReasonEnforced            = "Enforced"
	ReasonDisabled            = "Disabled"
	ReasonEnforcerUnavailable = "EnforcerUnavailable"
	ReasonProtectedNamespace  = "ProtectedNamespace"
	ReasonInvalidSpec         = "InvalidSpec"
	ReasonApplyFailed         = "ApplyFailed"
	ReasonEvictionPending     = "EvictionPending"
	ReasonNamespaceNotFound   = "NamespaceNotFound"
)

// Condition type and reasons that warn when NodePort or LoadBalancer Services expose isolated pods:
// traffic through a node port comes from the node, which the isolation does not cover.
const (
	ConditionExposed = "Exposed"

	ReasonNodePortService   = "NodePortService"
	ReasonNoNodePortService = "NoNodePortService"
)

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &NetworkIsolation{}, &NetworkIsolationList{})
		return nil
	})
}
