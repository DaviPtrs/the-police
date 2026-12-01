// Package config loads the operator configuration file, which is mounted from a ConfigMap and read
// once at start.
package config

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"
)

// Config is the operator configuration.
type Config struct {
	// ProtectedNamespaces are never isolated or hardened.
	ProtectedNamespaces []string `json:"protectedNamespaces"`

	Isolation Isolation `json:"isolation"`
	Hardening Hardening `json:"hardening"`
}

// Isolation configures the NetworkIsolation controller.
type Isolation struct {
	// Priority of the generated ClusterNetworkPolicies in the Admin tier. A lower number wins.
	Priority int32 `json:"priority"`

	// Enforcer is the DaemonSet of the agent that enforces ClusterNetworkPolicies. An isolation is
	// Ready only while this DaemonSet is available on every node.
	Enforcer Enforcer `json:"enforcer"`
}

// Enforcer names the agent DaemonSet.
type Enforcer struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
}

// Hardening configures the WorkloadHardening controller.
type Hardening struct {
	// DefaultRequests fill missing cpu and memory requests.
	DefaultRequests corev1.ResourceList `json:"defaultRequests"`
}

// Load reads, parses and validates the configuration file. Unknown fields are an error, so a typo in
// the ConfigMap stops the operator at start instead of being silently ignored.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: the path is the operator's own --config flag, set by whoever deploys it.
	if err != nil {
		return Config{}, fmt.Errorf("reading config %s: %w", path, err)
	}

	var cfg Config
	if err := yaml.UnmarshalStrict(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parsing config %s: %w", path, err)
	}

	if err := cfg.validate(); err != nil {
		return Config{}, fmt.Errorf("invalid config %s: %w", path, err)
	}
	// Hardening the agent would restart it on every node, and it lets all traffic through while it
	// restarts, so its namespace is protected whatever the config says.
	if !cfg.IsProtected(cfg.Isolation.Enforcer.Namespace) {
		cfg.ProtectedNamespaces = append(cfg.ProtectedNamespaces, cfg.Isolation.Enforcer.Namespace)
	}
	return cfg, nil
}

// IsProtected reports whether the operator must leave a namespace alone.
func (c Config) IsProtected(namespace string) bool {
	return slices.Contains(c.ProtectedNamespaces, namespace)
}

// validate returns every problem at once, so a broken ConfigMap is fixed in one round.
func (c Config) validate() error {
	var errs []error

	if c.Isolation.Priority < 0 || c.Isolation.Priority > 1000 {
		errs = append(errs, fmt.Errorf("isolation.priority must be between 0 and 1000, got %d", c.Isolation.Priority))
	}
	if problems := validation.IsDNS1123Label(c.Isolation.Enforcer.Namespace); len(problems) > 0 {
		errs = append(errs, fmt.Errorf("isolation.enforcer.namespace: %q is not a valid namespace name: %s", c.Isolation.Enforcer.Namespace, strings.Join(problems, "; ")))
	}
	if problems := validation.IsDNS1123Subdomain(c.Isolation.Enforcer.Name); len(problems) > 0 {
		errs = append(errs, fmt.Errorf("isolation.enforcer.name: %q is not a valid DaemonSet name: %s", c.Isolation.Enforcer.Name, strings.Join(problems, "; ")))
	}

	for _, name := range []corev1.ResourceName{corev1.ResourceCPU, corev1.ResourceMemory} {
		quantity, ok := c.Hardening.DefaultRequests[name]
		if !ok || quantity.Sign() <= 0 {
			errs = append(errs, fmt.Errorf("hardening.defaultRequests.%s must be greater than zero", name))
		}
	}
	for name := range c.Hardening.DefaultRequests {
		if name != corev1.ResourceCPU && name != corev1.ResourceMemory {
			errs = append(errs, fmt.Errorf("hardening.defaultRequests.%s is not supported, only cpu and memory", name))
		}
	}

	for _, namespace := range c.ProtectedNamespaces {
		if problems := validation.IsDNS1123Label(namespace); len(problems) > 0 {
			errs = append(errs, fmt.Errorf("protectedNamespaces: %q is not a valid namespace name: %s", namespace, strings.Join(problems, "; ")))
		}
	}

	return errors.Join(errs...)
}
