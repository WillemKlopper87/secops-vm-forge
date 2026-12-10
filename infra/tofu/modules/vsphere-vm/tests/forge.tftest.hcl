# Plan-only tests with a mocked provider: no cloud account needed.
# Run with `tofu init && tofu test` in the module directory (make check
# runs them when tofu is installed). They prove the module plans in each
# mode and attaches the right network; real permissions, IDs and quotas
# are only proven by a first real VM.

mock_provider "vsphere" {
  mock_data "vsphere_virtual_machine" {
    defaults = {
      guest_id                = "ubuntu64Guest"
      disks                   = [{ label = "disk0", size = 40, thin_provisioned = true, eagerly_scrub = false, unit_number = 0 }]
      network_interface_types = ["vmxnet3"]
      scsi_type               = "pvscsi"
    }
  }
}

variables {
  hostname      = "dev-alice-01"
  image_ref     = "Forge/Templates/forge-ubuntu-24.04-2026.12.1"
  instance_size = "4x8"
  user_data     = "#cloud-config\n{}"
  tags          = { forge-request-id = "req-1", forge-owner = "alice" }
  target        = { datacenter = "DC1", cluster = "Cluster-Eng", datastore = "vsanDatastore", folder = "Forge/VMs", quarantine_network = "pg-forge-quarantine", access_network = "pg-forge-access", domain = "internal.corp" }
}

run "quarantined_running" {
  command = plan
  variables {
    access_mode = "quarantine"
    power_state = "running"
  }
  assert {
    condition     = data.vsphere_network.net.name == "pg-forge-quarantine"
    error_message = "A quarantined VM must be on the quarantine port group."
  }
  assert {
    condition     = vsphere_virtual_machine.vm.network_interface[0].network_id == data.vsphere_network.net.id
    error_message = "The VM's NIC is not on the selected port group."
  }
  assert {
    condition     = vsphere_virtual_machine.vm.annotation == "Forge req-1 owner=alice"
    error_message = "Without a cost center the annotation names only the request and owner."
  }
}

run "cost_center_in_annotation" {
  command = plan
  variables {
    access_mode = "quarantine"
    power_state = "running"
    tags        = { forge-request-id = "req-1", forge-owner = "alice", forge-cost-center = "CC-4410" }
  }
  assert {
    condition     = vsphere_virtual_machine.vm.annotation == "Forge req-1 owner=alice cost-center=CC-4410"
    error_message = "vSphere has no cloud tags, so the cost center must be in the annotation."
  }
}

run "released_stopped" {
  command = plan
  variables {
    access_mode = "released"
    power_state = "stopped"
  }
  assert {
    condition     = data.vsphere_network.net.name == "pg-forge-access"
    error_message = "A released VM must be on the access port group."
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
