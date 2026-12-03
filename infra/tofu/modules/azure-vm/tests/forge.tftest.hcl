# Plan-only tests with a mocked provider: no cloud account needed.
# Run with `tofu init && tofu test` in the module directory (make check
# runs them when tofu is installed). They prove the module plans in each
# mode and attaches the right network; real permissions, IDs and quotas
# are only proven by a first real VM.

mock_provider "azurerm" {
  mock_resource "azurerm_network_interface" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-forge-vms-zan/providers/Microsoft.Network/networkInterfaces/dev-alice-01-nic" }
  }
  mock_resource "azurerm_linux_virtual_machine" {
    defaults = { id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-forge-vms-zan/providers/Microsoft.Compute/virtualMachines/dev-alice-01" }
  }
}
variables {
  hostname      = "dev-alice-01"
  image_ref     = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-gallery/providers/Microsoft.Compute/galleries/forge/images/ubuntu-24.04/versions/2026.12.1"
  instance_size = "Standard_D4s_v5"
  user_data     = "#cloud-config\n{}"
  tags          = { forge-request-id = "req-1", forge-owner = "alice" }
  target        = { subscription_id = "00000000-0000-0000-0000-000000000000", resource_group = "rg-forge-vms-zan", location = "southafricanorth", subnet_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/vnet/subnets/snet", quarantine_nsg_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-q", access_nsg_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-net/providers/Microsoft.Network/networkSecurityGroups/nsg-a", disk_encryption_set_id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-keys/providers/Microsoft.Compute/diskEncryptionSets/des" }
}

run "quarantined_running" {
  command = plan
  variables {
    access_mode = "quarantine"
    power_state = "running"
  }
  assert {
    condition     = azurerm_network_interface_security_group_association.vm.network_security_group_id == var.target.quarantine_nsg_id
    error_message = "A quarantined VM's NIC must carry the quarantine NSG."
  }
}

run "released_stopped" {
  command = plan
  variables {
    access_mode = "released"
    power_state = "stopped"
  }
  assert {
    condition     = azurerm_network_interface_security_group_association.vm.network_security_group_id == var.target.access_nsg_id
    error_message = "A released VM's NIC must carry the access NSG."
  }
}

run "bad_access_mode_refused" {
  command = plan
  variables {
    access_mode = "open"
    power_state = "running"
  }
  expect_failures = [var.access_mode]
}
