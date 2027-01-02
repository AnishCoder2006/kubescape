package getter

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	hostIPCPolicy = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: disallow-host-ipc
spec:
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE"]
      resources: ["pods"]
  validations:
  - expression: "!has(object.spec.hostIPC) || !object.spec.hostIPC"
`
	hostIPCBinding = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: disallow-host-ipc
spec:
  policyName: disallow-host-ipc
  validationActions: [Deny]
`
	paramsConfigMap = `apiVersion: v1
kind: ConfigMap
metadata:
  name: params
data:
  max: "3"
`
)

func writeRules(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	return dir
}

// A manifest applied to a cluster holds the policy with its binding and often
// its params. The policy must load from it, wherever the other objects are.
func TestLoadCustomRules_SkipsObjectsThatAreNotPolicies(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"binding after the policy":  {"p.yaml": hostIPCPolicy + "---\n" + hostIPCBinding},
		"binding before the policy": {"p.yaml": hostIPCBinding + "---\n" + hostIPCPolicy},
		"binding in its own file":   {"policy-ipc.yaml": hostIPCPolicy, "binding.yaml": hostIPCBinding},
		"params next to the policy": {"p.yaml": paramsConfigMap + "---\n" + hostIPCPolicy},
	} {
		t.Run(name, func(t *testing.T) {
			framework, err := LoadCustomRules(writeRules(t, files))
			require.NoError(t, err)
			require.Len(t, framework.Controls, 1)
			assert.Equal(t, "custom-disallow-host-ipc", framework.Controls[0].ControlID)
			assert.NotContains(t, framework.Controls[0].Rules[0].Rule, "policyName", "the rule keeps only the policy document")
		})
	}
}

func TestLoadCustomRules_WithoutAnyPolicyIsAnError(t *testing.T) {
	dir := writeRules(t, map[string]string{"binding.yaml": hostIPCBinding})

	_, err := LoadCustomRules(dir)
	require.ErrorContains(t, err, "no custom rules found")

	_, err = LoadCustomRules(filepath.Join(dir, "binding.yaml"))
	require.ErrorContains(t, err, "no ValidatingAdmissionPolicy found")
}

// Skipping must not hide a document that is, or may hold, a policy.
func TestLoadCustomRules_DoesNotSkipAPolicyItCannotRead(t *testing.T) {
	for name, document := range map[string]string{
		"another API version": "apiVersion: admissionregistration.k8s.io/v1beta1\nkind: ValidatingAdmissionPolicy\nmetadata:\n  name: beta\n",
		"no apiVersion":       "kind: ValidatingAdmissionPolicy\nmetadata:\n  name: x\n",
		"no kind":             "apiVersion: admissionregistration.k8s.io/v1\nmetadata:\n  name: x\n",
		"a list":              "apiVersion: v1\nkind: List\nitems: []\n",
		"a typed list":        "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyList\nitems: []\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadCustomRules(writeRules(t, map[string]string{"p.yaml": hostIPCPolicy + "---\n" + document}))
			require.ErrorContains(t, err, "document 2")
		})
	}
}

// Without the separator, two documents become one with duplicate keys, and the
// last kind wins. The policy in it must be an error and not go with the binding,
// even when another policy loads.
func TestLoadCustomRules_MissingSeparatorIsAnError(t *testing.T) {
	validPolicy := strings.ReplaceAll(hostIPCPolicy, "disallow-host-ipc", "another-policy")
	for name, files := range map[string]map[string]string{
		"valid policy in the same file":  {"p.yaml": validPolicy + "---\n" + hostIPCPolicy + hostIPCBinding},
		"valid policy in another file":   {"a.yaml": validPolicy, "p.yaml": hostIPCPolicy + hostIPCBinding},
		"params instead of a binding":    {"a.yaml": validPolicy, "p.yaml": hostIPCPolicy + paramsConfigMap},
		"binding in front of the policy": {"a.yaml": validPolicy, "p.yaml": hostIPCBinding + hostIPCPolicy},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadCustomRules(writeRules(t, files))
			require.ErrorContains(t, err, `key "apiVersion" already set in map`)
			require.ErrorContains(t, err, "p.yaml")
		})
	}
}

// The number in an error counts the skipped objects too, so it is the place of
// the policy in the file.
func TestLoadCustomRules_ErrorNamesTheDocumentInTheFile(t *testing.T) {
	badScore := "# @baseScore high\n" + strings.ReplaceAll(hostIPCPolicy, "disallow-host-ipc", "bad-score")
	for name, test := range map[string]struct{ content, want string }{
		"binding, policy, bad policy": {hostIPCBinding + "---\n" + hostIPCPolicy + "---\n" + badScore, "document 3"},
		"binding, bad policy":         {hostIPCBinding + "---\n" + badScore, "document 2"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadCustomRules(writeRules(t, map[string]string{"p.yaml": test.content}))
			require.ErrorContains(t, err, test.want)
		})
	}
}
