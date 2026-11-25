package provision

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
)

// TargetConfig is per-target infrastructure, loaded from the worker config.
// Module is passed verbatim as the OpenTofu module's `target` variable.
type TargetConfig struct {
	Provider string         `json:"provider"` // aws | azure | vsphere (must match the catalog)
	Module   map[string]any `json:"module"`
	Backend  Backend        `json:"backend"`
	Bastion  string         `json:"bastion,omitempty"`
}

// Backend is the OpenTofu state backend. Each request gets key forge/<id>.tfstate.
type Backend struct {
	Type   string            `json:"type"` // s3 (incl. S3-compatible) | azurerm
	Config map[string]string `json:"config"`
}

// PowerController stops/starts a VM where the OpenTofu provider has no power
// state (azurerm, vsphere). instanceID is the module's instance_id output.
type PowerController interface {
	Stop(ctx context.Context, instanceID string) error
	Start(ctx context.Context, instanceID string) error
}

// Keys each provider's module requires, and which pairs must differ
// (quarantine must never equal normal access).
var moduleKeys = map[string]struct {
	required []string
	distinct [2]string
}{
	"aws":     {[]string{"region", "subnet_id", "quarantine_sg_id", "access_sg_ids", "kms_key_id"}, [2]string{"quarantine_sg_id", "access_sg_ids"}},
	"azure":   {[]string{"subscription_id", "resource_group", "location", "subnet_id", "quarantine_nsg_id", "access_nsg_id", "disk_encryption_set_id"}, [2]string{"quarantine_nsg_id", "access_nsg_id"}},
	"vsphere": {[]string{"datacenter", "cluster", "datastore", "folder", "quarantine_network", "access_network"}, [2]string{"quarantine_network", "access_network"}},
}

func (t TargetConfig) Validate(id string) error {
	spec, ok := moduleKeys[t.Provider]
	if !ok {
		return fmt.Errorf("target %s: unknown provider %q", id, t.Provider)
	}
	var missing []string
	for _, k := range spec.required {
		if v, ok := t.Module[k]; !ok || v == nil || v == "" {
			missing = append(missing, k)
		}
	}
	var errs []error
	if len(missing) > 0 {
		sort.Strings(missing)
		errs = append(errs, fmt.Errorf("target %s: module needs %s", id, strings.Join(missing, ", ")))
	}
	if q, a := t.Module[spec.distinct[0]], t.Module[spec.distinct[1]]; q != nil && overlaps(q, a) {
		errs = append(errs, fmt.Errorf("target %s: %s must differ from %s", id, spec.distinct[0], spec.distinct[1]))
	}
	switch t.Backend.Type {
	case "s3", "azurerm":
	default:
		errs = append(errs, fmt.Errorf("target %s: backend.type must be s3 or azurerm", id))
	}
	if len(t.Backend.Config) == 0 {
		errs = append(errs, fmt.Errorf("target %s: backend.config is required", id))
	}
	return errors.Join(errs...)
}

func overlaps(q, a any) bool {
	qs := fmt.Sprint(q)
	if list, ok := a.([]any); ok {
		return slices.ContainsFunc(list, func(x any) bool { return fmt.Sprint(x) == qs })
	}
	return qs == fmt.Sprint(a)
}

// providerBlock configures the provider in the generated root module.
// Credentials always come from the environment (AWS_*, ARM_*, VSPHERE_*).
func providerBlock(provider string) (string, error) {
	switch provider {
	case "aws":
		return "provider \"aws\" {\n  region = var.target.region\n}\n", nil
	case "azure":
		return "provider \"azurerm\" {\n  features {}\n  subscription_id = var.target.subscription_id\n}\n", nil
	case "vsphere":
		return "provider \"vsphere\" {\n  allow_unverified_ssl = false\n}\n", nil
	}
	return "", fmt.Errorf("provision: unknown provider %q", provider)
}
