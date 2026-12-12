# Security policy

## Reporting a vulnerability

Please do not open a public issue. Report privately through GitHub's
"Report a vulnerability" button on the repository's Security tab (private
vulnerability reporting), or contact the maintainer, @WillemKlopper87, directly.

Include what you found, how to reproduce it, and the affected commit or version.
You can expect an acknowledgement within a few days.

## Scope

This repository holds the VM forge control plane, the image factory and the
catalog. Never put real credentials in an issue or pull request.

## Supply chain

CI actions are pinned to commit SHAs, Go tool versions are pinned in
`scripts/lib.sh`, and Trivy and gitleaks are installed from checksum-verified
releases. Dependabot keeps Go modules and GitHub Actions current.
