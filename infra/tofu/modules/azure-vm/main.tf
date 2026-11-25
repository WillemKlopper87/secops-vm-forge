# Azure VM module driven by forge-worker (internal/provision).
#   access_mode: quarantine | released  -> which NSG is attached to the NIC
#   power_state: accepted for interface parity; Azure power is handled by
#                internal/integrations/azurevm (azurerm has no power state).
# Review with your cloud team: subnet, NSGs, disk encryption set, SKU.

terraform {
  required_version = ">= 1.6"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    tls     = { source = "hashicorp/tls", version = "~> 4.0" }
  }
}

variable "hostname" { type = string }
variable "image_ref" { type = string }     # Azure Compute Gallery image version ID
variable "instance_size" { type = string } # e.g. Standard_D4s_v5
variable "user_data" { type = string }
variable "tags" { type = map(string) }
variable "power_state" { type = string }

variable "target" {
  type = object({
    subscription_id        = string
    resource_group         = string
    location               = string
    subnet_id              = string
    quarantine_nsg_id      = string
    access_nsg_id          = string
    disk_encryption_set_id = string
  })
}

variable "access_mode" {
  type = string
  validation {
    condition     = contains(["quarantine", "released"], var.access_mode)
    error_message = "access_mode must be quarantine or released."
  }
}

resource "azurerm_network_interface" "vm" {
  name                = "${var.hostname}-nic"
  location            = var.target.location
  resource_group_name = var.target.resource_group
  tags                = var.tags

  ip_configuration {
    name                          = "primary"
    subnet_id                     = var.target.subnet_id
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_network_interface_security_group_association" "vm" {
  network_interface_id      = azurerm_network_interface.vm.id
  network_security_group_id = var.access_mode == "released" ? var.target.access_nsg_id : var.target.quarantine_nsg_id
}

# Azure insists on an admin key, and cloud-init installs it for forgeadmin
# with sudo. Its private half is in the (encrypted, access-restricted) state,
# so it must never work: the provisioning bundle's forge_cloud_admin_lockdown
# role removes the key, revokes sudo and locks the account at first boot,
# before handover. Owners log in with SSH CA certificates to their own account.
resource "tls_private_key" "unused_admin" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "azurerm_linux_virtual_machine" "vm" {
  name                            = var.hostname
  computer_name                   = var.hostname
  location                        = var.target.location
  resource_group_name             = var.target.resource_group
  size                            = var.instance_size
  source_image_id                 = var.image_ref
  network_interface_ids           = [azurerm_network_interface.vm.id]
  admin_username                  = "forgeadmin"
  disable_password_authentication = true
  custom_data                     = base64encode(var.user_data)
  encryption_at_host_enabled      = true
  secure_boot_enabled             = true
  vtpm_enabled                    = true
  tags                            = merge(var.tags, { Name = var.hostname })

  admin_ssh_key {
    username   = "forgeadmin"
    public_key = tls_private_key.unused_admin.public_key_openssh
  }

  os_disk {
    caching                = "ReadWrite"
    storage_account_type   = "Premium_LRS"
    disk_encryption_set_id = var.target.disk_encryption_set_id
  }

  boot_diagnostics {} # managed storage account

  lifecycle {
    # Long-lived VMs are patched in place, never replaced by image or user-data drift.
    ignore_changes = [custom_data, source_image_id]
  }

  depends_on = [azurerm_network_interface_security_group_association.vm]
}

output "instance_id" { value = azurerm_linux_virtual_machine.vm.id }
output "private_ip" { value = azurerm_network_interface.vm.private_ip_address }
output "fqdn" { value = "${var.hostname}.internal.corp" }
