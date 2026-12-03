# Plan-only tests with a mocked provider: no cloud account needed.
# Run with `tofu init && tofu test` in the module directory (make check
# runs them when tofu is installed). They prove the module plans in each
# mode and attaches the right network; real permissions, IDs and quotas
# are only proven by a first real VM.

mock_provider "aws" {}

variables {
  hostname      = "dev-alice-01"
  image_ref     = "ami-0123456789abcdef0"
  instance_size = "t3.large"
  user_data     = "#cloud-config\n{}"
  tags          = { forge-request-id = "req-1", forge-owner = "alice" }
  target        = { region = "eu-west-1", subnet_id = "subnet-0123456789abcdef0", quarantine_sg_id = "sg-0aaaaaaaaaaaaaaaa", access_sg_ids = ["sg-0bbbbbbbbbbbbbbbb"], kms_key_id = "arn:aws:kms:eu-west-1:111111111111:key/00000000-0000-0000-0000-000000000000" }
}

run "quarantined_running" {
  command = plan
  variables {
    access_mode = "quarantine"
    power_state = "running"
  }
  assert {
    condition     = aws_instance.vm.vpc_security_group_ids == toset(["sg-0aaaaaaaaaaaaaaaa"])
    error_message = "A quarantined VM must have only the quarantine security group."
  }
  assert {
    condition     = aws_ec2_instance_state.vm.state == "running"
    error_message = "power_state running was not applied."
  }
}

run "released_stopped" {
  command = plan
  variables {
    access_mode = "released"
    power_state = "stopped"
  }
  assert {
    condition     = aws_instance.vm.vpc_security_group_ids == toset(["sg-0bbbbbbbbbbbbbbbb"])
    error_message = "A released VM must have the access security groups, not the quarantine one."
  }
  assert {
    condition     = aws_ec2_instance_state.vm.state == "stopped"
    error_message = "power_state stopped was not applied."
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
