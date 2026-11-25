package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExampleWorkerConfigLoads(t *testing.T) {
	for k, v := range map[string]string{
		"FALCON_CLIENT_ID": "id", "FALCON_CLIENT_SECRET": "s", "SIEM_TOKEN": "t",
		"VAULT_TOKEN": "v", "NOTIFY_WEBHOOK_URL": "https://hooks.example/x",
		"ARM_TENANT_ID": "t", "ARM_CLIENT_ID": "c", "ARM_CLIENT_SECRET": "s",
		"VSPHERE_SERVER": "vc", "VSPHERE_USER": "u", "VSPHERE_PASSWORD": "p",
	} {
		t.Setenv(k, v)
	}
	c, s, err := LoadWorkerConfig("../../deploy/worker.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Targets) != 3 || c.Targets["onprem-vsphere"].Module["quarantine_network"] == nil || s.VaultToken != "v" {
		t.Fatalf("config not loaded: %+v", c)
	}
}

func TestWorkerConfigRejects(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "w.yaml")
	os.WriteFile(bad, []byte(`
callbackBaseUrl: http://insecure/cb
bundle: {url: https://a/b, commit: ""}
siem: {type: syslog}
targets:
  t1: {provider: aws, module: {region: r, subnet_id: s, quarantine_sg_id: sg-1, access_sg_ids: [sg-1], kms_key_id: k}, backend: {type: s3, config: {bucket: b}}}
  t2: {provider: azure, module: {location: x}, backend: {type: gcs, config: {}}}
`), 0o600)
	_, _, err := LoadWorkerConfig(bad)
	if err == nil {
		t.Fatal("bad config accepted")
	}
	for _, want := range []string{"callbackBaseUrl must be an https", "bundle.commit", "siem.type", "quarantine_sg_id must differ", "FALCON_CLIENT_SECRET",
		"t2: module needs access_nsg_id", "backend.type must be s3 or azurerm", "ARM_CLIENT_SECRET"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
	os.WriteFile(bad, []byte("falcon: {baseUrl: https://x, clientSecret: oops}\n"), 0o600)
	if _, _, err := LoadWorkerConfig(bad); err == nil || !strings.Contains(err.Error(), "clientSecret") {
		t.Fatalf("secret field in config file must be rejected, got %v", err)
	}
}
