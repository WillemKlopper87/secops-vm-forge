# AWS VM module driven by forge-worker (internal/provision/tofu.go).
# Every lifecycle operation is a variable change:
#   access_mode: quarantine (deny-all except SecOps jump host) | released
#   power_state: running | stopped
# Review subnet, KMS, IMDS and security-group choices with your cloud team.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

variable "hostname" { type = string }
variable "image_ref" { type = string }     # AMI from the image registry
variable "instance_size" { type = string } # from the catalog compute profile
variable "user_data" { type = string }     # rendered cloud-init
variable "tags" { type = map(string) }

variable "target" {
  type = object({
    region           = string
    subnet_id        = string
    quarantine_sg_id = string
    access_sg_ids    = list(string)
    kms_key_id       = string
  })
}

variable "access_mode" {
  type = string
  validation {
    condition     = contains(["quarantine", "released"], var.access_mode)
    error_message = "access_mode must be quarantine or released."
  }
}

variable "power_state" {
  type = string
  validation {
    condition     = contains(["running", "stopped"], var.power_state)
    error_message = "power_state must be running or stopped."
  }
}

locals {
  security_groups = var.access_mode == "released" ? var.target.access_sg_ids : [var.target.quarantine_sg_id]
}

resource "aws_instance" "vm" {
  ami                    = var.image_ref
  instance_type          = var.instance_size
  subnet_id              = var.target.subnet_id
  user_data              = var.user_data
  vpc_security_group_ids = local.security_groups

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 only
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    kms_key_id  = var.target.kms_key_id
    volume_type = "gp3"
    tags        = merge(var.tags, { Name = var.hostname })
  }

  tags = merge(var.tags, { Name = var.hostname })

  lifecycle {
    # Long-lived VMs are patched in place, never replaced by a new image or
    # by user-data drift (later operations pass empty user-data).
    ignore_changes = [user_data, ami]
  }
}

resource "aws_ec2_instance_state" "vm" {
  instance_id = aws_instance.vm.id
  state       = var.power_state
}

output "instance_id" { value = aws_instance.vm.id }
output "private_ip" { value = aws_instance.vm.private_ip }
output "fqdn" { value = "${var.hostname}.internal.corp" }
