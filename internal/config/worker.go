package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	"sigs.k8s.io/yaml"

	"github.com/WillemKlopper87/secops-vm-forge/internal/provision"
)

// WorkerConfig is the non-secret configuration of forge-worker's real
// backends (FORGE_WORKER_CONFIG). Secrets are read from the environment only:
//
//	FALCON_CLIENT_ID, FALCON_CLIENT_SECRET, SIEM_TOKEN, VAULT_TOKEN,
//	NOTIFY_WEBHOOK_URL, FORGE_CALLBACK_KEY
//	ARM_TENANT_ID, ARM_CLIENT_ID, ARM_CLIENT_SECRET   (when an azure target exists)
//	VSPHERE_SERVER, VSPHERE_USER, VSPHERE_PASSWORD    (when a vsphere target exists)
//
// The ARM_* and VSPHERE_* names are the ones the OpenTofu providers read, so
// one set of credentials serves both OpenTofu and the power adapters.
type WorkerConfig struct {
	CallbackBaseURL string `json:"callbackBaseUrl"`
	ArtifactDir     string `json:"artifactDir"` // shared with forge-api
	GitRepo         string `json:"gitRepo"`
	GitPush         bool   `json:"gitPush"`
	Bundle          struct {
		URL    string `json:"url"`
		Commit string `json:"commit"`
	} `json:"bundle"`
	Tofu struct {
		Binary     string `json:"binary"`
		ModulesDir string `json:"modulesDir"`
		WorkRoot   string `json:"workRoot"`
	} `json:"tofu"`
	Targets map[string]provision.TargetConfig `json:"targets"`
	Falcon  struct {
		BaseURL string `json:"baseUrl"`
	} `json:"falcon"`
	SIEM struct {
		Type  string `json:"type"` // splunk | elastic
		URL   string `json:"url"`
		Index string `json:"index"`
	} `json:"siem"`
	Vault struct {
		Addr  string `json:"addr"`
		Mount string `json:"mount"`
		Role  string `json:"role"`
	} `json:"vault"`
}

// Secrets holds values that must never be in a config file.
type Secrets struct {
	FalconClientID, FalconClientSecret, SIEMToken, VaultToken, WebhookURL string
	AzureTenantID, AzureClientID, AzureClientSecret                       string
	VSphereServer, VSphereUser, VSpherePassword                           string
}

func LoadWorkerConfig(path string) (*WorkerConfig, Secrets, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- path comes from operator-supplied flags/config, not remote input
	if err != nil {
		return nil, Secrets{}, err
	}
	var c WorkerConfig
	if err := yaml.UnmarshalStrict(b, &c); err != nil {
		return nil, Secrets{}, fmt.Errorf("parse %s: %w", path, err)
	}
	s := Secrets{
		FalconClientID:     os.Getenv("FALCON_CLIENT_ID"),
		FalconClientSecret: os.Getenv("FALCON_CLIENT_SECRET"),
		SIEMToken:          os.Getenv("SIEM_TOKEN"),
		VaultToken:         os.Getenv("VAULT_TOKEN"),
		WebhookURL:         os.Getenv("NOTIFY_WEBHOOK_URL"),
		AzureTenantID:      os.Getenv("ARM_TENANT_ID"),
		AzureClientID:      os.Getenv("ARM_CLIENT_ID"),
		AzureClientSecret:  os.Getenv("ARM_CLIENT_SECRET"),
		VSphereServer:      os.Getenv("VSPHERE_SERVER"),
		VSphereUser:        os.Getenv("VSPHERE_USER"),
		VSpherePassword:    os.Getenv("VSPHERE_PASSWORD"),
	}
	return &c, s, c.validate(s)
}

func httpsURL(name, v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%s must be an https URL (got %q)", name, v)
	}
	return nil
}

func (c *WorkerConfig) validate(s Secrets) error {
	var errs []error
	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	add(httpsURL("callbackBaseUrl", c.CallbackBaseURL))
	add(httpsURL("bundle.url", c.Bundle.URL))
	add(httpsURL("falcon.baseUrl", c.Falcon.BaseURL))
	add(httpsURL("siem.url", c.SIEM.URL))
	add(httpsURL("vault.addr", c.Vault.Addr))
	if c.Bundle.Commit == "" {
		add(errors.New("bundle.commit is required"))
	}
	if c.ArtifactDir == "" || c.GitRepo == "" || c.Tofu.ModulesDir == "" || c.Tofu.WorkRoot == "" {
		add(errors.New("artifactDir, gitRepo, tofu.modulesDir and tofu.workRoot are required"))
	}
	if c.SIEM.Type != "splunk" && c.SIEM.Type != "elastic" {
		add(fmt.Errorf("siem.type must be splunk or elastic (got %q)", c.SIEM.Type))
	}
	if c.SIEM.Index == "" || c.Vault.Mount == "" || c.Vault.Role == "" {
		add(errors.New("siem.index, vault.mount and vault.role are required"))
	}
	if len(c.Targets) == 0 {
		add(errors.New("at least one target is required"))
	}
	need := map[string]string{
		"FALCON_CLIENT_ID": s.FalconClientID, "FALCON_CLIENT_SECRET": s.FalconClientSecret,
		"SIEM_TOKEN": s.SIEMToken, "VAULT_TOKEN": s.VaultToken, "NOTIFY_WEBHOOK_URL": s.WebhookURL,
	}
	for id, t := range c.Targets {
		add(t.Validate(id))
		switch t.Provider {
		case "azure":
			need["ARM_TENANT_ID"], need["ARM_CLIENT_ID"], need["ARM_CLIENT_SECRET"] = s.AzureTenantID, s.AzureClientID, s.AzureClientSecret
		case "vsphere":
			need["VSPHERE_SERVER"], need["VSPHERE_USER"], need["VSPHERE_PASSWORD"] = s.VSphereServer, s.VSphereUser, s.VSpherePassword
		}
	}
	var missing []string
	for name, v := range need {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		add(fmt.Errorf("missing environment variables: %s", strings.Join(sortStrings(missing), ", ")))
	}
	return errors.Join(errs...)
}
