# vSphere VM module driven by forge-worker (internal/provision).
#   access_mode: quarantine | released  -> which port group the NIC is on
#   power_state: accepted for interface parity; power is handled by
#                internal/integrations/vspherevm (the provider has no power state).
# Cloud-init reads user-data from guestinfo (VMware datasource, configured in
# the golden image by forge_base for vSphere builds).

terraform {
  required_version = ">= 1.6"
  required_providers {
    vsphere = { source = "hashicorp/vsphere", version = "~> 2.8" }
  }
}

variable "hostname" { type = string }
variable "image_ref" { type = string }     # template path, e.g. forge-templates/forge-rocky-9-cis-l1-2026.12.1
variable "instance_size" { type = string } # "<vcpu>x<memory GB>", e.g. "4x16"
variable "user_data" { type = string }
variable "tags" { type = map(string) }
variable "power_state" { type = string }

variable "target" {
  type = object({
    datacenter         = string
    cluster            = string
    datastore          = string
    folder             = string
    quarantine_network = string
    access_network     = string
    domain             = optional(string, "internal.corp")
  })
}

variable "access_mode" {
  type = string
  validation {
    condition     = contains(["quarantine", "released"], var.access_mode)
    error_message = "access_mode must be quarantine or released."
  }
}

locals {
  size = split("x", var.instance_size)
}

data "vsphere_datacenter" "dc" { name = var.target.datacenter }

data "vsphere_compute_cluster" "cluster" {
  name          = var.target.cluster
  datacenter_id = data.vsphere_datacenter.dc.id
}

data "vsphere_datastore" "ds" {
  name          = var.target.datastore
  datacenter_id = data.vsphere_datacenter.dc.id
}

data "vsphere_network" "net" {
  name          = var.access_mode == "released" ? var.target.access_network : var.target.quarantine_network
  datacenter_id = data.vsphere_datacenter.dc.id
}

data "vsphere_virtual_machine" "template" {
  name          = var.image_ref
  datacenter_id = data.vsphere_datacenter.dc.id
}

resource "vsphere_virtual_machine" "vm" {
  name             = var.hostname
  folder           = var.target.folder
  resource_pool_id = data.vsphere_compute_cluster.cluster.resource_pool_id
  datastore_id     = data.vsphere_datastore.ds.id
  num_cpus         = tonumber(local.size[0])
  memory           = tonumber(local.size[1]) * 1024
  guest_id         = data.vsphere_virtual_machine.template.guest_id
  firmware         = data.vsphere_virtual_machine.template.firmware
  annotation       = trimspace("Forge ${var.tags["forge-request-id"]} owner=${var.tags["forge-owner"]} ${lookup(var.tags, "forge-cost-center", "") == "" ? "" : "cost-center=${lookup(var.tags, "forge-cost-center", "")}"}")

  network_interface {
    network_id   = data.vsphere_network.net.id
    adapter_type = data.vsphere_virtual_machine.template.network_interface_types[0]
  }

  disk {
    label            = "disk0"
    size             = data.vsphere_virtual_machine.template.disks[0].size
    thin_provisioned = data.vsphere_virtual_machine.template.disks[0].thin_provisioned
  }

  clone {
    template_uuid = data.vsphere_virtual_machine.template.id
  }

  extra_config = {
    "guestinfo.metadata"          = base64encode(jsonencode({ "local-hostname" = var.hostname, "instance-id" = var.tags["forge-request-id"] }))
    "guestinfo.metadata.encoding" = "base64"
    "guestinfo.userdata"          = base64encode(var.user_data)
    "guestinfo.userdata.encoding" = "base64"
  }

  lifecycle {
    ignore_changes = [clone, extra_config, annotation]
  }
}

output "instance_id" { value = vsphere_virtual_machine.vm.moid }
output "private_ip" { value = vsphere_virtual_machine.vm.default_ip_address }
output "fqdn" { value = "${var.hostname}.${var.target.domain}" }
