# Plan: separate LVM volumes in the golden images

Decision 11 (design.md section 8, 2 December 2026): golden images get separate volumes for
`/var`, `/var/tmp`, `/var/log`, `/var/log/audit` and `/home`. Full logs then cannot fill the root
disk (which would stop auditd and sshd), and CIS mount options apply per volume. `/tmp` stays the
size-capped tmpfs it already is (`forge_base`). This is a plan; nothing is built yet.

## The constraint

Every image starts from a vendor cloud image with one root partition (ext4 on Ubuntu, XFS on
Rocky, RHEL 8 and RHEL 9; Azure's RHEL `lvm-gen2` images use LVM but keep everything in one root volume). XFS cannot
shrink and ext4 cannot shrink while mounted, so the root disk cannot be split in place.

## Options

| Option | How | Verdict |
|---|---|---|
| **A. Second "system" disk with LVM** | The image build adds a second disk, puts LVM on it and moves `/var` and `/home` onto it. The image (AMI, gallery version, vSphere template) carries both disks. | **Recommended.** Works from the same vendor images and Packer sources; adds one disk per VM. |
| B. Build from ISO (kickstart / Ubuntu autoinstall) | Lay out LVM on the root disk at install time. | The cleanest layout, but it means new Packer sources for three platforms and our own base images instead of vendor ones. Revisit if A causes trouble. |
| C. Loop files or bind mounts | Files on the root disk mounted as volumes. | Satisfies scanners without stopping a full disk. Rejected. |

## Design (option A)

**Volume group** `vg_forge` on the second disk (`/dev/sdb`, `/dev/nvme1n1` and so on; found as the
only unpartitioned non-root disk, never by name). Starting sizes on a 24 GiB disk:

| Volume | Size | Mount options |
|---|---|---|
| `lv_var` → `/var` | 8 GiB | `nodev,nosuid` |
| `lv_var_tmp` → `/var/tmp` | 2 GiB | `nodev,nosuid,noexec` (developer overlay: `exec`, like EXC-DEV-003 for `/tmp`) |
| `lv_var_log` → `/var/log` | 4 GiB | `nodev,nosuid,noexec` |
| `lv_var_log_audit` → `/var/log/audit` | 4 GiB | `nodev,nosuid,noexec` |
| `lv_home` → `/home` | 4 GiB | `nodev,nosuid` |
| free | 2 GiB | headroom for `lvextend` |

Size `/var/log/audit` from auditd's `max_log_file` × `num_logs` plus margin, and check that
`space_left` and `admin_space_left` trigger before the volume fills.

**Image build:** a new Ansible role, `forge_lvm_layout`, runs first in the image playbook, before
anything writes to `/var`. It:

1. creates the PV, VG and LVs, and formats them (XFS on RHEL family, ext4 on Ubuntu);
2. stops the writers (rsyslog, journald, auditd via `service auditd stop`, cloud-init is done);
3. copies `/var` and `/home` with `rsync -aAXH`, then moves the old directories aside;
4. writes `/etc/fstab` entries by UUID with the options above and `x-systemd.device-timeout`;
5. runs `restorecon -RF` on SELinux distros;
6. reboots and asserts that every mount is present with the right options, failing the build if
   not;
7. removes the old copies.

**Per platform:**

- **AWS:** add a second `launch_block_device_mappings` (gp3, encrypted, `delete_on_termination`) to
  each `amazon-ebs` source; the AMI records both. In `tofu/modules/aws-vm`, add an
  `ebs_block_device` for the same device name, so the KMS key and size come from the target and
  compute profile.
- **Azure:** use `disk_additional_size` on the `azure-arm` sources so the gallery image version
  carries a data disk at LUN 0. VERIFY that `azurerm_linux_virtual_machine` creates VMs from
  images with data disks; if not, attach the data disk in OpenTofu and run the layout role at
  first boot instead of in the image.
- **vSphere:** a second disk on the template (`vsphere-clone` storage block, VERIFY), and a
  second `disk` block (`unit_number = 1`) in `tofu/modules/vsphere-vm`.

**Growth:** compute profiles gain a `systemDiskGB`. At first boot, the Forge agent grows the PV
(`pvresize`) when the provisioned disk is larger than the image's, and extends `lv_home` and
`lv_var` with `--resizefs`. Owners never touch the LVM layout themselves.

**CIS:** add `ADD-IMG-009` to the Additions Register for the separate-partition and mount-option
rules (`partition_for_var`, `partition_for_var_tmp`, `partition_for_var_log`,
`partition_for_var_log_audit`, `partition_for_home`, and their `mount_option_*` rules). Most are
CIS Level 2, so they are not in the Level 1 profile today. `forge-imagereg tailor` fails the build
if a rule is missing from a distro's content. The register entry needs the same approval as the
others, which decision 11 covers.

## Order of work

1. Build the `forge_lvm_layout` role and test it in a privileged container with a loop device
   (Ubuntu 24.04 and Rocky 9, then RHEL 8 and 9), the way the Ubuntu image steps were tested.
2. AWS pilot images (Ubuntu, Rocky, RHEL 8, RHEL 9), with the `aws-vm` module change. Build, provision a VM and
   run the weekly scan to confirm the new rules pass.
3. Azure, then vSphere, after the VERIFY items are confirmed.
4. ADD-IMG-009 goes live with the first image that has the layout.

The estimate is 3 to 4 days of build work, plus a pilot image cycle per platform.

## What this does not change

- **Existing VMs keep their single volume.** Long-lived VMs are patched in place, never re-imaged
  (`ignore_changes = [ami]`), so the layout reaches them only when they are rebuilt or replaced at
  lease end. Their weekly scans skip the new rules until then, because the rules ship with the new
  image's tailoring.
- **Root disk size stays at 20 GiB**, now with headroom because `/var` has moved.
- **Cost:** one extra 24 GiB encrypted disk per VM and per image snapshot.
