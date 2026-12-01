// Package hardening implements the WorkloadHardening controller.
package hardening

import (
	"fmt"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"

	"github.com/DaviPtrs/the-police/api/v1alpha1"
)

// Identity is the user and group a container's process runs as, as its pods report it.
type Identity struct {
	UID int64
	GID int64
}

// Change is one field hardening sets, or would set in a preview.
type Change struct {
	Container string
	Field     string
	Value     string
	// Original is the value that RestrictedOverwrite replaced. It is empty when the field was unset.
	Original string
}

func (c Change) String() string {
	if c.Original != "" {
		return fmt.Sprintf("%s: %s = %s (was %s)", c.Container, c.Field, c.Value, c.Original)
	}
	return fmt.Sprintf("%s: %s = %s", c.Container, c.Field, c.Value)
}

// Finding is an issue hardening reports without changing it.
type Finding struct {
	// Code is a stable name for the issue, such as RunsAsRoot.
	Code string
	// Container is empty when the issue belongs to the whole pod.
	Container string
	Detail    string
}

func (f Finding) String() string {
	if f.Container == "" {
		return fmt.Sprintf("%s: %s", f.Code, f.Detail)
	}
	return fmt.Sprintf("%s: %s: %s", f.Container, f.Code, f.Detail)
}

// ContainerPlan holds the fields hardening sets on one container. Fields it leaves unset are not
// touched.
type ContainerPlan struct {
	SecurityContext corev1.SecurityContext
	Requests        corev1.ResourceList
}

// Plan is what hardening sets on one pod template, by container name, and what it only reports.
type Plan struct {
	Containers     map[string]ContainerPlan
	InitContainers map[string]ContainerPlan
	Changes        []Change
	Findings       []Finding
}

// observedIdentities returns, by container name, the identity that every pod reports for that
// container. A container is left out when a pod does not report it or when pods disagree, as they
// do in the middle of a rollout to another image.
func observedIdentities(pods []corev1.Pod) map[string]Identity {
	var identities map[string]Identity
	for i, pod := range pods {
		reported := reportedIdentities(pod)
		if i == 0 {
			identities = reported
			continue
		}
		for name, identity := range identities {
			if other, ok := reported[name]; !ok || other != identity {
				delete(identities, name)
			}
		}
	}
	return identities
}

// reportedIdentities returns the identity each container of one pod reports, init containers too.
func reportedIdentities(pod corev1.Pod) map[string]Identity {
	identities := map[string]Identity{}
	for _, status := range slices.Concat(pod.Status.InitContainerStatuses, pod.Status.ContainerStatuses) {
		if status.User != nil && status.User.Linux != nil {
			identities[status.Name] = Identity{UID: status.User.Linux.UID, GID: status.User.Linux.GID}
		}
	}
	return identities
}

// planPodSpec decides what to set on a pod template to meet the restricted Pod Security Standard,
// https://kubernetes.io/docs/concepts/security/pod-security-standards/, and what to report.
// Init containers follow the same rules as the other containers.
func planPodSpec(spec corev1.PodSpec, identities map[string]Identity, mode v1alpha1.Mode, defaults corev1.ResourceList) Plan {
	plan := Plan{
		Containers:     map[string]ContainerPlan{},
		InitContainers: map[string]ContainerPlan{},
		Findings:       podFindings(spec),
	}
	podSecurity := spec.SecurityContext
	if podSecurity == nil {
		podSecurity = &corev1.PodSecurityContext{}
	}
	for _, c := range spec.InitContainers {
		plan.add(plan.InitContainers, planContainer(c, podSecurity, identities, mode, defaults))
	}
	for _, c := range spec.Containers {
		plan.add(plan.Containers, planContainer(c, podSecurity, identities, mode, defaults))
	}
	return plan
}

func (p *Plan) add(into map[string]ContainerPlan, c *containerPlanner) {
	if len(c.changes) > 0 {
		into[c.name] = c.plan
	}
	p.Changes = append(p.Changes, c.changes...)
	p.Findings = append(p.Findings, c.findings...)
}

// podFindings reports what the pod shares with its node. None of it is ever changed.
func podFindings(spec corev1.PodSpec) []Finding {
	var findings []Finding
	if spec.HostNetwork {
		findings = append(findings, Finding{Code: "HostNetwork", Detail: "the pod uses the node's network namespace"})
	}
	if spec.HostPID {
		findings = append(findings, Finding{Code: "HostPID", Detail: "the pod sees the node's processes"})
	}
	if spec.HostIPC {
		findings = append(findings, Finding{Code: "HostIPC", Detail: "the pod uses the node's IPC namespace"})
	}
	for _, volume := range spec.Volumes {
		if volume.HostPath != nil {
			findings = append(findings, Finding{Code: "HostPath", Detail: fmt.Sprintf("volume %s mounts %s from the node", volume.Name, volume.HostPath.Path)})
		}
	}
	return findings
}

// containerPlanner collects what hardening sets on one container and what it reports.
type containerPlanner struct {
	name     string
	plan     ContainerPlan
	changes  []Change
	findings []Finding
}

func (p *containerPlanner) change(field, value, original string) {
	p.changes = append(p.changes, Change{Container: p.name, Field: field, Value: value, Original: original})
}

func (p *containerPlanner) report(code, detail string) {
	p.findings = append(p.findings, Finding{Code: code, Container: p.name, Detail: detail})
}

func planContainer(c corev1.Container, pod *corev1.PodSecurityContext, identities map[string]Identity, mode v1alpha1.Mode, defaults corev1.ResourceList) *containerPlanner {
	p := &containerPlanner{name: c.Name}
	security := c.SecurityContext
	if security == nil {
		security = &corev1.SecurityContext{}
	}
	identity, known := identities[c.Name]
	// Evidence that the change is safe: every pod of the workload runs this container as non-root.
	nonRoot := known && identity.UID != 0

	p.planSeccomp(security, pod, mode)
	p.planPrivilege(security, mode)
	p.planUser(security, pod, identity, known, mode)
	p.planCapabilities(security, nonRoot, mode)
	p.planRequests(c.Resources, defaults)

	if !ptr.Deref(security.ReadOnlyRootFilesystem, false) {
		p.report("WritableRootFilesystem", "readOnlyRootFilesystem is not true; it can break the app, so it is never set")
	}
	for _, port := range c.Ports {
		if port.HostPort != 0 {
			p.report("HostPort", fmt.Sprintf("port %d is published on the node as %d", port.ContainerPort, port.HostPort))
		}
	}
	return p
}

// planSeccomp sets the runtime's default seccomp profile when neither the container nor the pod
// sets one.
func (p *containerPlanner) planSeccomp(security *corev1.SecurityContext, pod *corev1.PodSecurityContext, mode v1alpha1.Mode) {
	profile := security.SeccompProfile
	if profile == nil {
		profile = pod.SeccompProfile
	}

	switch {
	case profile == nil:
		p.setSeccompRuntimeDefault("")
	case profile.Type != corev1.SeccompProfileTypeUnconfined:
		return
	case mode == v1alpha1.ModeRestrictedOverwrite:
		p.setSeccompRuntimeDefault(string(corev1.SeccompProfileTypeUnconfined))
	default:
		p.report("SeccompUnconfined", "seccompProfile.type is Unconfined")
	}
}

func (p *containerPlanner) setSeccompRuntimeDefault(original string) {
	p.plan.SecurityContext.SeccompProfile = &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}
	p.change("securityContext.seccompProfile.type", string(corev1.SeccompProfileTypeRuntimeDefault), original)
}

// planPrivilege turns off privilege escalation. The API server rejects allowPrivilegeEscalation=false
// on a privileged container or one that adds CAP_SYS_ADMIN, so those keep it unset unless
// RestrictedOverwrite removes the privilege first.
func (p *containerPlanner) planPrivilege(security *corev1.SecurityContext, mode v1alpha1.Mode) {
	overwrite := mode == v1alpha1.ModeRestrictedOverwrite
	privileged := ptr.Deref(security.Privileged, false)
	if privileged && overwrite {
		p.plan.SecurityContext.Privileged = ptr.To(false)
		p.change("securityContext.privileged", "false", "true")
		privileged = false
	}
	if privileged {
		p.report("Privileged", "the container is privileged")
	}
	blocked := privileged || (addsCapSysAdmin(security) && !overwrite)

	escalation := security.AllowPrivilegeEscalation
	switch {
	case escalation == nil && blocked:
		// Unset is all the API server accepts here.
	case escalation == nil:
		p.setNoPrivilegeEscalation("")
	case !*escalation:
		// Already false.
	case overwrite:
		p.setNoPrivilegeEscalation("true")
	default:
		p.report("AllowPrivilegeEscalation", "allowPrivilegeEscalation is true")
	}
}

func (p *containerPlanner) setNoPrivilegeEscalation(original string) {
	p.plan.SecurityContext.AllowPrivilegeEscalation = ptr.To(false)
	p.change("securityContext.allowPrivilegeEscalation", "false", original)
}

func addsCapSysAdmin(security *corev1.SecurityContext) bool {
	return security.Capabilities != nil && slices.Contains(security.Capabilities.Add, "CAP_SYS_ADMIN")
}

// planUser makes the container run as non-root. Safe mode only does it where the pods already run
// as a non-root user; the Restricted modes do it anyway and report the pods that will not start.
func (p *containerPlanner) planUser(security *corev1.SecurityContext, pod *corev1.PodSecurityContext, identity Identity, known bool, mode v1alpha1.Mode) {
	runAsNonRoot := effective(security.RunAsNonRoot, pod.RunAsNonRoot)
	runAsUser := effective(security.RunAsUser, pod.RunAsUser)
	runAsGroup := effective(security.RunAsGroup, pod.RunAsGroup)

	rootUser := runAsUser != nil && *runAsUser == 0
	if rootUser {
		p.report("RunAsUserZero", "runAsUser is 0, which is never changed")
	}

	switch {
	case ptr.Deref(runAsNonRoot, false):
		return
	case runAsNonRoot != nil && mode != v1alpha1.ModeRestrictedOverwrite:
		p.report("RunAsNonRootFalse", "runAsNonRoot is false")
		return
	case known && identity.UID != 0:
		p.setRunAsNonRoot(runAsNonRoot)
		// Pinning the user the pods already run as changes nothing at runtime, and lets the kubelet
		// check runAsNonRoot when the image names its user instead of giving a UID.
		if runAsUser == nil {
			p.plan.SecurityContext.RunAsUser = ptr.To(identity.UID)
			p.change("securityContext.runAsUser", fmt.Sprint(identity.UID), "")
		}
		if runAsGroup == nil {
			p.plan.SecurityContext.RunAsGroup = ptr.To(identity.GID)
			p.change("securityContext.runAsGroup", fmt.Sprint(identity.GID), "")
		}
		return
	case mode == v1alpha1.ModeSafe && known:
		p.report("RunsAsRoot", "the pods run as UID 0, so runAsNonRoot and capabilities.drop stay unset")
		return
	case mode == v1alpha1.ModeSafe:
		p.report("UnknownUser", "no pod running the current template reports its user, so runAsNonRoot and capabilities.drop stay unset")
		return
	}

	// The Restricted modes set runAsNonRoot without evidence that the pods can run as non-root.
	p.setRunAsNonRoot(runAsNonRoot)
	if known || rootUser {
		p.report("WillNotStart", "the pods run as UID 0, so they will not start with runAsNonRoot")
	} else {
		p.report("MayNotStart", "no pod running the current template reports its user, so the pods may not start with runAsNonRoot")
	}
}

func (p *containerPlanner) setRunAsNonRoot(current *bool) {
	original := ""
	if current != nil {
		original = fmt.Sprint(*current)
	}
	p.plan.SecurityContext.RunAsNonRoot = ptr.To(true)
	p.change("securityContext.runAsNonRoot", "true", original)
}

// effective returns the container's setting, or the pod's when the container leaves it unset.
func effective[T any](container, pod *T) *T {
	if container != nil {
		return container
	}
	return pod
}

// planCapabilities drops every capability. Safe mode only does it where the pods run as non-root.
// Adding a capability other than NET_BIND_SERVICE is reported, or removed by RestrictedOverwrite.
func (p *containerPlanner) planCapabilities(security *corev1.SecurityContext, nonRoot bool, mode v1alpha1.Mode) {
	var drop, add []corev1.Capability
	if security.Capabilities != nil {
		drop, add = security.Capabilities.Drop, security.Capabilities.Add
	}
	overwrite := mode == v1alpha1.ModeRestrictedOverwrite

	switch {
	case slices.Contains(drop, "ALL"):
		// Already dropped.
	case drop == nil && (nonRoot || mode != v1alpha1.ModeSafe):
		p.capabilities().Drop = []corev1.Capability{"ALL"}
		p.change("securityContext.capabilities.drop", "[ALL]", "")
	case drop == nil:
		// Safe mode without evidence: the runAsNonRoot finding already explains it.
	case overwrite:
		p.capabilities().Drop = []corev1.Capability{"ALL"}
		p.change("securityContext.capabilities.drop", "[ALL]", fmt.Sprint(drop))
	default:
		p.report("CapabilitiesNotDropped", fmt.Sprintf("capabilities.drop is %v, without ALL", drop))
	}

	allowed := []corev1.Capability{}
	for _, capability := range add {
		if capability == "NET_BIND_SERVICE" {
			allowed = append(allowed, capability)
		}
	}
	switch {
	case len(allowed) == len(add):
		// Nothing to remove.
	case overwrite:
		p.capabilities().Add = allowed
		p.change("securityContext.capabilities.add", fmt.Sprint(allowed), fmt.Sprint(add))
	default:
		p.report("CapabilitiesAdded", fmt.Sprintf("capabilities.add is %v; only NET_BIND_SERVICE is allowed", add))
	}
}

func (p *containerPlanner) capabilities() *corev1.Capabilities {
	if p.plan.SecurityContext.Capabilities == nil {
		p.plan.SecurityContext.Capabilities = &corev1.Capabilities{}
	}
	return p.plan.SecurityContext.Capabilities
}

// planRequests fills missing cpu and memory requests. A resource with a limit but no request is
// left alone: the API server copies the limit into the request, and a default could exceed the
// limit or change the pod's QoS class. Limits are only reported. Without defaults, as in a namespace
// with a LimitRange, which sets the resources itself, nothing is set or reported.
func (p *containerPlanner) planRequests(resources corev1.ResourceRequirements, defaults corev1.ResourceList) {
	if defaults == nil {
		return
	}
	noLimit := map[corev1.ResourceName]string{corev1.ResourceCPU: "NoCPULimit", corev1.ResourceMemory: "NoMemoryLimit"}
	for _, name := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory} {
		_, hasRequest := resources.Requests[name]
		_, hasLimit := resources.Limits[name]
		if !hasLimit {
			p.report(noLimit[name], fmt.Sprintf("resources.limits.%s is not set", name))
		}
		if hasRequest || hasLimit {
			continue
		}
		if p.plan.Requests == nil {
			p.plan.Requests = corev1.ResourceList{}
		}
		quantity := defaults[name]
		p.plan.Requests[name] = quantity
		p.change("resources.requests."+string(name), quantity.String(), "")
	}
}
