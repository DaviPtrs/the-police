package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

const validConfig = `
protectedNamespaces: [kube-system, local-path-storage]
isolation:
  priority: 10
  enforcer:
    namespace: kube-system
    name: kube-network-policies
hardening:
  defaultRequests:
    cpu: 100m
    memory: 128Mi
`

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Basic behaviour: the expected path of each function.

func TestLoad(t *testing.T) {
	cfg, err := Load(writeConfig(t, validConfig))
	if err != nil {
		t.Fatalf("Load() returned an error for a valid config: %v", err)
	}

	want := Config{
		ProtectedNamespaces: []string{"kube-system", "local-path-storage"},
		Isolation: Isolation{
			Priority: 10,
			Enforcer: Enforcer{Namespace: "kube-system", Name: "kube-network-policies"},
		},
		Hardening: Hardening{DefaultRequests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		}},
	}
	if diff := cmp.Diff(want, cfg); diff != "" {
		t.Errorf("Load() mismatch (-want +got):\n%s", diff)
	}
}

func TestLoadRejectsBadConfig(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr []string
	}{
		{
			name:    "unknown field, such as a typo",
			content: strings.Replace(validConfig, "protectedNamespaces", "protectedNamespace", 1),
			wantErr: []string{`unknown field "protectedNamespace"`},
		},
		{
			name:    "priority above the Admin tier range",
			content: strings.Replace(validConfig, "priority: 10", "priority: 1001", 1),
			wantErr: []string{"isolation.priority must be between 0 and 1000, got 1001"},
		},
		{
			name:    "missing enforcer",
			content: strings.Replace(validConfig, "  enforcer:\n    namespace: kube-system\n    name: kube-network-policies\n", "", 1),
			wantErr: []string{"isolation.enforcer.namespace", "isolation.enforcer.name"},
		},
		{
			name:    "zero default request",
			content: strings.Replace(validConfig, "cpu: 100m", "cpu: 0", 1),
			wantErr: []string{"hardening.defaultRequests.cpu must be greater than zero"},
		},
		{
			name:    "missing default request",
			content: strings.Replace(validConfig, "memory: 128Mi", "", 1),
			wantErr: []string{"hardening.defaultRequests.memory must be greater than zero"},
		},
		{
			name:    "unsupported resource",
			content: validConfig + "    ephemeral-storage: 1Gi\n",
			wantErr: []string{"hardening.defaultRequests.ephemeral-storage is not supported"},
		},
		{
			name:    "invalid namespace name",
			content: strings.Replace(validConfig, "kube-system", "Kube_System", 1),
			wantErr: []string{`"Kube_System" is not a valid namespace name`},
		},
		{
			name:    "every problem is reported at once",
			content: strings.Replace(strings.Replace(validConfig, "priority: 10", "priority: -1", 1), "cpu: 100m", "cpu: 0", 1),
			wantErr: []string{"isolation.priority must be between 0 and 1000", "hardening.defaultRequests.cpu must be greater than zero"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, tt.content))
			if err == nil {
				t.Fatal("Load() accepted an invalid config")
			}
			for _, want := range tt.wantErr {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Load() error = %q, want it to contain %q", err, want)
				}
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil || !strings.Contains(err.Error(), "reading config") {
		t.Errorf("Load() error = %v, want a reading config error", err)
	}
}

func TestIsProtected(t *testing.T) {
	cfg := Config{ProtectedNamespaces: []string{"kube-system"}}

	if !cfg.IsProtected("kube-system") {
		t.Error("kube-system should be protected")
	}
	if cfg.IsProtected("tenant-a") {
		t.Error("tenant-a should not be protected")
	}
}

// Tricky cases: edges that are easy to get wrong. The comment above each test says why.

// The agent enforces every isolation. Hardening it would restart it on every node, and it lets all
// traffic through while it restarts, so its namespace is protected even when the config leaves it out.
func TestLoadProtectsTheEnforcerNamespace(t *testing.T) {
	cfg, err := Load(writeConfig(t, strings.Replace(validConfig, "namespace: kube-system", "namespace: network", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.IsProtected("network") {
		t.Errorf("protectedNamespaces = %v, want the enforcer's namespace in it", cfg.ProtectedNamespaces)
	}
}
