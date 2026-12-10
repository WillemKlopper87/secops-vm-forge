# Forge golden image factory: AWS, Azure and on-prem vSphere × Ubuntu 24.04 and Rocky 9.
#
# Every source runs the same ordered steps (each must pass before the next):
#   1 prepare        base packages, firewall (SSH kept open), SCAP content, provider agents
#   2 verify IDs     forge-imagereg tailor -datastream: catalog rule IDs exist
#   3 cis-generate   oscap generates Ansible remediation for the tailored profile
#   4 cis-apply      apply it
#   5 agents         auditd rules, rsyslog->SIEM, Falcon (no AID), osquery, forge-agent, SSH CA
#   6 scan           OpenSCAP scan -> ARF
#   7 gate           forge-imagereg gate: any failure = no image
#   7b CVE gate      package inventory copied off the VM -> Trivy SBOM + scan on the
#                    build host -> forge-imagereg cvegate (fixable Critical/High = no image)
#   8 seal           strip identity, assert no Falcon AID (Azure: waagent deprovision)
#
# Secrets come from the environment, never variables in files:
#   FALCON_CID, FALCON_PROVISIONING_TOKEN (optional), SIEM_CA_PEM,
#   AWS credentials (instance profile or OIDC), Azure CLI login, VSPHERE_SERVER/USER/PASSWORD.
#
# Run from the repo root, one source at a time:
#   packer init infra/packer
#   packer build -only='forge-golden.azure-arm.azure-rocky-9' -var-file=infra/packer/pilot.pkrvars.hcl infra/packer

packer {
  required_plugins {
    amazon = {
      source  = "github.com/hashicorp/amazon"
      version = "~> 1.3"
    }
    azure = {
      source  = "github.com/hashicorp/azure"
      version = "~> 2.1"
    }
    vsphere = {
      source  = "github.com/hashicorp/vsphere"
      version = "~> 1.4"
    }
    ansible = {
      source  = "github.com/hashicorp/ansible"
      version = "~> 1.1"
    }
  }
}

# ---- common -------------------------------------------------------------------

variable "image_version" {
  type        = string
  description = "e.g. 2026.12.1"
}

variable "ssh_allowed_cidrs" {
  type        = list(string)
  description = "CIDRs kept open for SSH by the host firewall (runner + bastions)."
}

variable "bundle_pubkey" {
  type        = string
  description = "Base64 Ed25519 public key that verifies provisioning bundles."
  default     = "rOHcAWt+g/Q0auKaZGonPJFpbKgy3BaeomHWsQzIgxw="
}

variable "ssh_user_ca_pubkey" {
  type        = string
  description = "Vault SSH user CA public key trusted for certificate logins."
}

variable "ansible_playbook_el8" {
  type        = string
  description = "ansible-playbook from ansible-core 2.16, for RHEL 8 builds (scripts/image-build.sh sets it)."
  default     = "ansible-playbook"
}

# ---- AWS ----------------------------------------------------------------------

variable "region" {
  type    = string
  default = "eu-west-1"
}

variable "subnet_id" {
  type    = string
  default = ""
}

variable "security_group_id" {
  type    = string
  default = ""
}

variable "kms_key_id" {
  type    = string
  default = ""
}

variable "ami_users" {
  type    = list(string)
  default = []
}

# ---- Azure --------------------------------------------------------------------

variable "azure_subscription_id" {
  type    = string
  default = ""
}

variable "azure_location" {
  type    = string
  default = "southafricanorth"
}

variable "azure_build_resource_group" {
  type        = string
  default     = ""
  description = "Existing RG for temporary build resources."
}

variable "azure_vnet_resource_group" {
  type    = string
  default = ""
}

variable "azure_vnet_name" {
  type    = string
  default = ""
}

variable "azure_subnet_name" {
  type    = string
  default = ""
}

variable "azure_gallery_resource_group" {
  type    = string
  default = ""
}

variable "azure_gallery_name" {
  type    = string
  default = "forge"
}

# ---- vSphere ------------------------------------------------------------------

variable "vsphere_server" {
  type    = string
  default = env("VSPHERE_SERVER")
}

variable "vsphere_user" {
  type      = string
  default   = env("VSPHERE_USER")
  sensitive = true
}

variable "vsphere_password" {
  type      = string
  default   = env("VSPHERE_PASSWORD")
  sensitive = true
}

variable "vsphere_datacenter" {
  type    = string
  default = ""
}

variable "vsphere_cluster" {
  type    = string
  default = ""
}

variable "vsphere_datastore" {
  type    = string
  default = ""
}

variable "vsphere_build_network" {
  type    = string
  default = ""
}

variable "vsphere_template_folder" {
  type    = string
  default = "forge-templates"
}

variable "vsphere_base_templates" {
  type = map(string)
  default = {
    "ubuntu-24.04" = "base/ubuntu-24.04-cloudimg"
    "rocky-9"      = "base/rocky-9-genericcloud"
    "rhel-8"       = "base/rhel-8-kvm" # Red Hat KVM guest image (qcow2 from access.redhat.com), imported as a template
    "rhel-9"       = "base/rhel-9-kvm"
  }
  description = "Upstream cloud images imported as templates (cloud-init with the VMware datasource)."
}

variable "vsphere_build_ssh_pubkey" {
  type        = string
  default     = ""
  description = "Per-run build key (CI generates it); injected through guestinfo."
}

# RHEL on vSphere registers with Red Hat for the build and unregisters at
# seal. AWS and Azure RHEL images are pay-as-you-go and use Red Hat's cloud
# update infrastructure (RHUI), so they need no registration.
variable "rhsm_org" {
  type      = string
  default   = ""
  sensitive = true
}

variable "rhsm_activation_key" {
  type      = string
  default   = ""
  sensitive = true
}

variable "vsphere_build_ssh_key_file" {
  type    = string
  default = ""
}

locals {
  repo      = abspath("${path.root}/../..")
  ansible   = "${local.repo}/infra/ansible"
  build_dir = "${local.repo}/build"
  imagereg  = "${local.repo}/bin/forge-imagereg"
  stamp     = formatdate("YYYYMMDDhhmm", timestamp())

  # Source name -> distro and provider. Source names are <provider>-<distro>.
  builds = {
    "aws-ubuntu-24.04"     = { distro = "ubuntu-24.04", provider = "aws" }
    "aws-rocky-9"          = { distro = "rocky-9", provider = "aws" }
    "azure-ubuntu-24.04"   = { distro = "ubuntu-24.04", provider = "azure" }
    "azure-rocky-9"        = { distro = "rocky-9", provider = "azure" }
    "vsphere-ubuntu-24.04" = { distro = "ubuntu-24.04", provider = "vsphere" }
    "vsphere-rocky-9"      = { distro = "rocky-9", provider = "vsphere" }
    "aws-rhel-8"           = { distro = "rhel-8", provider = "aws" }
    "aws-rhel-9"           = { distro = "rhel-9", provider = "aws" }
    "azure-rhel-8"         = { distro = "rhel-8", provider = "azure" }
    "azure-rhel-9"         = { distro = "rhel-9", provider = "azure" }
    "vsphere-rhel-8"       = { distro = "rhel-8", provider = "vsphere" }
    "vsphere-rhel-9"       = { distro = "rhel-9", provider = "vsphere" }
  }

  tags = {
    "forge:managed"       = "true"
    "forge:image-version" = var.image_version
    "forge:baseline"      = "cis-l1-curated"
  }

  vsphere_userdata = base64encode(<<-EOT
    #cloud-config
    users:
      - name: packer
        sudo: ALL=(ALL) NOPASSWD:ALL
        shell: /bin/bash
        ssh_authorized_keys: ["${var.vsphere_build_ssh_pubkey}"]
    EOT
  )
}

# ---- base sources -------------------------------------------------------------

source "amazon-ebs" "aws" {
  region                      = var.region
  instance_type               = "t3.large"
  subnet_id                   = var.subnet_id
  security_group_id           = var.security_group_id
  associate_public_ip_address = false
  ssh_interface               = "private_ip"
  ssh_timeout                 = "15m"
  encrypt_boot                = true
  kms_key_id                  = var.kms_key_id
  ami_users                   = var.ami_users
  imds_support                = "v2.0"
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  deprecate_at  = timeadd(timestamp(), "2160h") # 90 days
  run_tags      = merge(local.tags, { "Name" = "forge-image-build" })
  snapshot_tags = local.tags
}

source "azure-arm" "azure" {
  use_azure_cli_auth                     = true # az login --identity (build VM) or azure/login (CI)
  subscription_id                        = var.azure_subscription_id
  build_resource_group_name              = var.azure_build_resource_group
  virtual_network_resource_group_name    = var.azure_vnet_resource_group
  virtual_network_name                   = var.azure_vnet_name
  virtual_network_subnet_name            = var.azure_subnet_name
  private_virtual_network_with_public_ip = false
  os_type                                = "Linux"
  vm_size                                = "Standard_D4s_v5"
  communicator                           = "ssh"
  ssh_username                           = "packer"
  ssh_timeout                            = "20m"
  # Trusted Launch: the gallery image definitions must be created with
  # SecurityType=TrustedLaunch (see infra/README.md) for the VM module's
  # secure boot / vTPM to work.
  security_type       = "TrustedLaunch"
  secure_boot_enabled = true
  vtpm_enabled        = true
  azure_tags          = local.tags
}

source "vsphere-clone" "vsphere" {
  vcenter_server       = var.vsphere_server
  username             = var.vsphere_user
  password             = var.vsphere_password
  insecure_connection  = false
  datacenter           = var.vsphere_datacenter
  cluster              = var.vsphere_cluster
  datastore            = var.vsphere_datastore
  folder               = var.vsphere_template_folder
  network              = var.vsphere_build_network
  CPUs                 = 2
  RAM                  = 4096
  convert_to_template  = true
  communicator         = "ssh"
  ssh_username         = "packer"
  ssh_private_key_file = var.vsphere_build_ssh_key_file
  ssh_timeout          = "20m"
  ip_wait_timeout      = "20m"
  configuration_parameters = {
    "guestinfo.userdata"          = local.vsphere_userdata
    "guestinfo.userdata.encoding" = "base64"
  }
}

build {
  name = "forge-golden"

  # ---- AWS ----
  source "amazon-ebs.aws" {
    name         = "aws-ubuntu-24.04"
    ami_name     = "forge-ubuntu-24.04-cis-l1-${var.image_version}-${local.stamp}"
    ssh_username = "ubuntu"
    source_ami_filter {
      filters = {
        name                = "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"
        virtualization-type = "hvm"
        root-device-type    = "ebs"
        architecture        = "x86_64"
      }
      owners      = ["099720109477"] # Canonical
      most_recent = true
    }
    launch_block_device_mappings {
      device_name           = "/dev/sda1"
      volume_size           = 20
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = var.kms_key_id
      delete_on_termination = true
    }
    tags = merge(local.tags, { "forge:distro" = "ubuntu-24.04", "Name" = "forge-ubuntu-24.04-${var.image_version}" })
  }

  source "amazon-ebs.aws" {
    name         = "aws-rocky-9"
    ami_name     = "forge-rocky-9-cis-l1-${var.image_version}-${local.stamp}"
    ssh_username = "rocky"
    source_ami_filter {
      filters = {
        name                = "Rocky-9-EC2-Base-9.*x86_64*"
        virtualization-type = "hvm"
        root-device-type    = "ebs"
        architecture        = "x86_64"
      }
      owners      = ["792107900819"] # Rocky Enterprise Software Foundation; VERIFY before first build
      most_recent = true
    }
    # VERIFY the root device name of the Rocky AMI (aws ec2 describe-images).
    launch_block_device_mappings {
      device_name           = "/dev/sda1"
      volume_size           = 20
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = var.kms_key_id
      delete_on_termination = true
    }
    tags = merge(local.tags, { "forge:distro" = "rocky-9", "Name" = "forge-rocky-9-${var.image_version}" })
  }

  source "amazon-ebs.aws" {
    name         = "aws-rhel-8"
    ami_name     = "forge-rhel-8-cis-l1-${var.image_version}-${local.stamp}"
    ssh_username = "ec2-user"
    source_ami_filter {
      filters = {
        name                = "RHEL-8.*_HVM-*-x86_64-*-Hourly2-GP3"
        virtualization-type = "hvm"
        root-device-type    = "ebs"
        architecture        = "x86_64"
      }
      owners      = ["309956199498"] # Red Hat; VERIFY before first build
      most_recent = true
    }
    launch_block_device_mappings {
      device_name           = "/dev/sda1"
      volume_size           = 20
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = var.kms_key_id
      delete_on_termination = true
    }
    tags = merge(local.tags, { "forge:distro" = "rhel-8", "Name" = "forge-rhel-8-${var.image_version}" })
  }

  source "amazon-ebs.aws" {
    name         = "aws-rhel-9"
    ami_name     = "forge-rhel-9-cis-l1-${var.image_version}-${local.stamp}"
    ssh_username = "ec2-user"
    source_ami_filter {
      filters = {
        name                = "RHEL-9.*_HVM-*-x86_64-*-Hourly2-GP3"
        virtualization-type = "hvm"
        root-device-type    = "ebs"
        architecture        = "x86_64"
      }
      owners      = ["309956199498"] # Red Hat; VERIFY before first build
      most_recent = true
    }
    launch_block_device_mappings {
      device_name           = "/dev/sda1"
      volume_size           = 20
      volume_type           = "gp3"
      encrypted             = true
      kms_key_id            = var.kms_key_id
      delete_on_termination = true
    }
    tags = merge(local.tags, { "forge:distro" = "rhel-9", "Name" = "forge-rhel-9-${var.image_version}" })
  }

  # ---- Azure (publishes to an Azure Compute Gallery) ----
  source "azure-arm.azure" {
    name            = "azure-ubuntu-24.04"
    image_publisher = "Canonical"
    image_offer     = "ubuntu-24_04-lts"
    image_sku       = "server"
    shared_image_gallery_destination {
      subscription         = var.azure_subscription_id
      resource_group       = var.azure_gallery_resource_group
      gallery_name         = var.azure_gallery_name
      image_name           = "ubuntu-24.04-cis-l1"
      image_version        = var.image_version
      storage_account_type = "Standard_ZRS"
      target_region {
        name = var.azure_location
      }
    }
  }

  source "azure-arm.azure" {
    name            = "azure-rocky-9"
    image_publisher = "resf" # Rocky Enterprise Software Foundation; VERIFY offer/sku/plan
    image_offer     = "rockylinux-x86_64"
    image_sku       = "9-base"
    plan_info {
      plan_name      = "9-base"
      plan_product   = "rockylinux-x86_64"
      plan_publisher = "resf"
    }
    shared_image_gallery_destination {
      subscription         = var.azure_subscription_id
      resource_group       = var.azure_gallery_resource_group
      gallery_name         = var.azure_gallery_name
      image_name           = "rocky-9-cis-l1"
      image_version        = var.image_version
      storage_account_type = "Standard_ZRS"
      target_region {
        name = var.azure_location
      }
    }
  }

  source "azure-arm.azure" {
    name            = "azure-rhel-8"
    image_publisher = "RedHat" # pay-as-you-go; VERIFY sku with az vm image list --publisher RedHat --offer RHEL
    image_offer     = "RHEL"
    image_sku       = "8-lvm-gen2"
    shared_image_gallery_destination {
      subscription         = var.azure_subscription_id
      resource_group       = var.azure_gallery_resource_group
      gallery_name         = var.azure_gallery_name
      image_name           = "rhel-8-cis-l1"
      image_version        = var.image_version
      storage_account_type = "Standard_ZRS"
      target_region {
        name = var.azure_location
      }
    }
  }

  source "azure-arm.azure" {
    name            = "azure-rhel-9"
    image_publisher = "RedHat" # pay-as-you-go; VERIFY sku with az vm image list --publisher RedHat --offer RHEL
    image_offer     = "RHEL"
    image_sku       = "9-lvm-gen2"
    shared_image_gallery_destination {
      subscription         = var.azure_subscription_id
      resource_group       = var.azure_gallery_resource_group
      gallery_name         = var.azure_gallery_name
      image_name           = "rhel-9-cis-l1"
      image_version        = var.image_version
      storage_account_type = "Standard_ZRS"
      target_region {
        name = var.azure_location
      }
    }
  }

  # ---- vSphere (template in a folder) ----
  source "vsphere-clone.vsphere" {
    name     = "vsphere-ubuntu-24.04"
    template = var.vsphere_base_templates["ubuntu-24.04"]
    vm_name  = "forge-ubuntu-24.04-cis-l1-${var.image_version}"
  }

  source "vsphere-clone.vsphere" {
    name     = "vsphere-rocky-9"
    template = var.vsphere_base_templates["rocky-9"]
    vm_name  = "forge-rocky-9-cis-l1-${var.image_version}"
  }

  source "vsphere-clone.vsphere" {
    name     = "vsphere-rhel-8"
    template = var.vsphere_base_templates["rhel-8"]
    vm_name  = "forge-rhel-8-cis-l1-${var.image_version}"
  }

  source "vsphere-clone.vsphere" {
    name     = "vsphere-rhel-9"
    template = var.vsphere_base_templates["rhel-9"]
    vm_name  = "forge-rhel-9-cis-l1-${var.image_version}"
  }

  # 0. Let first-boot cloud-init (and its package locks) finish.
  provisioner "shell" {
    inline = ["cloud-init status --wait > /dev/null || true"]
  }

  # 0a. RHEL on vSphere: register with Red Hat for package access (forge_seal
  # unregisters). The values come from the env file, not the command line.
  provisioner "shell" {
    only             = ["vsphere-clone.vsphere-rhel-8", "vsphere-clone.vsphere-rhel-9"]
    environment_vars = ["RHSM_ORG=${var.rhsm_org}", "RHSM_KEY=${var.rhsm_activation_key}"]
    use_env_var_file = true
    inline = [
      "[ -n \"$RHSM_ORG\" ] && [ -n \"$RHSM_KEY\" ] || { echo 'set rhsm_org and rhsm_activation_key'; exit 1; }",
      "sudo subscription-manager register --org \"$RHSM_ORG\" --activationkey \"$RHSM_KEY\"",
    ]
  }

  # 1. Prepare
  provisioner "ansible" {
    playbook_file    = "${local.ansible}/image-prepare.yml"
    user             = build.User
    use_proxy        = false
    ansible_env_vars = ["ANSIBLE_CONFIG=${local.ansible}/ansible.cfg"]
    # RHEL 8 modules must run on platform-python 3.6, which ansible-core
    # 2.17+ cannot target.
    command = local.builds[source.name].distro == "rhel-8" ? var.ansible_playbook_el8 : "ansible-playbook"
    extra_arguments = ["-e", jsonencode({
      forge_distro            = local.builds[source.name].distro
      forge_provider          = local.builds[source.name].provider
      forge_build_name        = source.name
      forge_image_version     = var.image_version
      forge_build_user        = build.User
      forge_ssh_allowed_cidrs = var.ssh_allowed_cidrs
    })]
  }

  # 2. Every rule/profile ID in the catalog must exist in this exact datastream.
  provisioner "shell-local" {
    inline = [
      "${local.imagereg} tailor -catalog ${local.repo}/catalog/catalog.yaml -out ${local.build_dir}/${source.name}/tailoring-check -datastream ${local.builds[source.name].distro}=${local.build_dir}/${source.name}/datastream.xml",
      "diff -r -q ${local.build_dir}/${source.name}/tailoring-check ${local.repo}/infra/oscap || { echo 'infra/oscap is stale: run make tailor'; exit 1; }",
    ]
  }

  # 3. Generate CIS remediation from the tailored profile
  provisioner "ansible" {
    playbook_file    = "${local.ansible}/image-cis-generate.yml"
    user             = build.User
    use_proxy        = false
    ansible_env_vars = ["ANSIBLE_CONFIG=${local.ansible}/ansible.cfg"]
    # RHEL 8 modules must run on platform-python 3.6, which ansible-core
    # 2.17+ cannot target.
    command = local.builds[source.name].distro == "rhel-8" ? var.ansible_playbook_el8 : "ansible-playbook"
    extra_arguments = ["-e", jsonencode({
      forge_distro     = local.builds[source.name].distro
      forge_build_name = source.name
      forge_build_user = build.User
    })]
  }

  # 4. Apply it
  provisioner "ansible" {
    playbook_file    = "${local.ansible}/image-cis-apply.yml"
    user             = build.User
    use_proxy        = false
    ansible_env_vars = ["ANSIBLE_CONFIG=${local.ansible}/ansible.cfg"]
    # RHEL 8 modules must run on platform-python 3.6, which ansible-core
    # 2.17+ cannot target.
    command = local.builds[source.name].distro == "rhel-8" ? var.ansible_playbook_el8 : "ansible-playbook"
    extra_arguments = ["--become", "-e", jsonencode({
      forge_distro       = local.builds[source.name].distro
      forge_cis_playbook = abspath("${local.build_dir}/${source.name}/cis-remediation.yml")
    })]
  }

  # 5. Telemetry agents and Forge tooling
  provisioner "ansible" {
    playbook_file    = "${local.ansible}/image-agents.yml"
    user             = build.User
    use_proxy        = false
    ansible_env_vars = ["ANSIBLE_CONFIG=${local.ansible}/ansible.cfg"]
    # RHEL 8 modules must run on platform-python 3.6, which ansible-core
    # 2.17+ cannot target.
    command = local.builds[source.name].distro == "rhel-8" ? var.ansible_playbook_el8 : "ansible-playbook"
    extra_arguments = ["-e", jsonencode({
      forge_distro             = local.builds[source.name].distro
      forge_provider           = local.builds[source.name].provider
      forge_build_name         = source.name
      forge_image_version      = var.image_version
      forge_build_user         = build.User
      forge_bundle_pubkey      = var.bundle_pubkey
      forge_ssh_user_ca_pubkey = var.ssh_user_ca_pubkey
    })]
  }

  # 6. Scan
  provisioner "ansible" {
    playbook_file    = "${local.ansible}/image-scan.yml"
    user             = build.User
    use_proxy        = false
    ansible_env_vars = ["ANSIBLE_CONFIG=${local.ansible}/ansible.cfg"]
    # RHEL 8 modules must run on platform-python 3.6, which ansible-core
    # 2.17+ cannot target.
    command = local.builds[source.name].distro == "rhel-8" ? var.ansible_playbook_el8 : "ansible-playbook"
    extra_arguments = ["-e", jsonencode({
      forge_distro     = local.builds[source.name].distro
      forge_build_name = source.name
    })]
  }

  # 7. Gate: a non-zero exit aborts the build, so no image is ever created.
  provisioner "shell-local" {
    inline = [
      "${local.imagereg} gate -catalog ${local.repo}/catalog/catalog.yaml -distro ${local.builds[source.name].distro} -arf ${local.build_dir}/${source.name}/arf.xml -json ${local.build_dir}/${source.name}/gate.json",
    ]
  }

  # 7b. SBOM and CVE gate. Only the package database and OS release files
  # leave the VM (no scanner is installed on the image); Trivy and the gate
  # run on the build host, and a failure aborts the build like step 7.
  provisioner "shell" {
    inline = [
      "sudo tar -C / --dereference --ignore-failed-read -czf /tmp/forge-pkgdb.tgz etc/os-release usr/lib/os-release etc/redhat-release etc/system-release etc/debian_version etc/lsb-release var/lib/dpkg/status var/lib/rpm usr/lib/sysimage/rpm 2>/dev/null",
      "sudo chown \"$(id -u)\" /tmp/forge-pkgdb.tgz",
    ]
  }
  provisioner "file" {
    direction   = "download"
    source      = "/tmp/forge-pkgdb.tgz"
    destination = "${local.build_dir}/${source.name}/pkgdb.tgz"
  }
  provisioner "shell" {
    inline = ["rm -f /tmp/forge-pkgdb.tgz"]
  }
  provisioner "shell-local" {
    inline = [
      "${local.repo}/scripts/image-cve-scan.sh ${local.builds[source.name].distro} ${local.build_dir}/${source.name}",
    ]
  }

  # 8. Seal
  provisioner "ansible" {
    playbook_file    = "${local.ansible}/image-seal.yml"
    user             = build.User
    use_proxy        = false
    ansible_env_vars = ["ANSIBLE_CONFIG=${local.ansible}/ansible.cfg"]
    # RHEL 8 modules must run on platform-python 3.6, which ansible-core
    # 2.17+ cannot target.
    command = local.builds[source.name].distro == "rhel-8" ? var.ansible_playbook_el8 : "ansible-playbook"
    extra_arguments = ["-e", jsonencode({
      forge_distro     = local.builds[source.name].distro
      forge_provider   = local.builds[source.name].provider
      forge_build_name = source.name
      forge_build_user = build.User
    })]
  }

  post-processor "manifest" {
    output     = "${local.build_dir}/packer-manifest.json"
    strip_path = true
    custom_data = {
      image_version = var.image_version
    }
  }
}
