package forge.decision

# Input:
#   request: manifest.Request (metadata + spec)
#   quota:   {"maxVMs", "activeVMs", "maxVCPU", "activeVCPU"}
#   profile: catalog.ComputeProfile for the requested size
#
# Output: {"tier": <approval tier>, "deny": [<reasons>]}

default tier := "security-review"

ad_hoc := count(object.get(input.request.spec, "adHocExceptions", []))

within_quota if {
	input.quota.activeVMs < input.quota.maxVMs
	input.quota.activeVCPU + input.profile.vcpu <= input.quota.maxVCPU
}

# Developer/workstation within quota and using only standing exceptions: no human needed.
tier := "auto-approved" if {
	input.request.spec.role in {"developer", "workstation"}
	ad_hoc == 0
	within_quota
}

# Server role with no ad-hoc exceptions: team lead signs off.
tier := "team-lead-review" if {
	input.request.spec.role == "server"
	ad_hoc == 0
	within_quota
}

# Anything with ad-hoc CIS exceptions, or over quota, falls to the default: security-review.

deny contains msg if {
	input.profile.vcpu > 8
	msg := "compute profiles above 8 vCPU need a capacity ticket"
}

deny contains msg if {
	input.request.spec.leaseDays > 180
	input.request.spec.role == "developer"
	ad_hoc > 0
	msg := "developer VMs with ad-hoc CIS exceptions are limited to 180-day leases"
}

decision := {"tier": tier, "deny": deny}
