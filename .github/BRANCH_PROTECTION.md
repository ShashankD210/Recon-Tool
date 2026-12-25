# Protecting the `main` branch

This repository runs automated checks for Python compatibility, container
runtime behavior, dependency vulnerabilities, secrets, and software bills of
materials. Protecting `main` ensures those checks are enforced before changes
are merged.

## Recommended GitHub ruleset

In **Settings → Rules → Rulesets**, leave the existing `DGTS` ruleset's
current scope and protections intact unless you intentionally want to change
them. The current `DGTS` ruleset applies to **all branches** (`~ALL`) and
currently enforces deletion and non-fast-forward protections. Create a separate
ruleset scoped specifically to `main` for the following additional rules:

- Require a pull request before merging.
- Require branches to be up to date before merging.
- Require the following status checks (select the exact check names shown by
  GitHub for the latest successful workflow runs):
  - `container`
  - `test (3.10)`
  - `test (3.11)`
  - `test (3.12)`
  - `test (3.13)`
  - `test (3.14)`
  - `Audit Python dependencies`
  - `Scan repository history for secrets`
  - `Scan Docker image for vulnerabilities and generate SBOM`
  - `Generate Python dependency SBOM`
- Continue blocking force pushes and branch deletion.
- Do not require an approval if this repository has only one active
  maintainer, because self-review would prevent that maintainer from merging.
  If a second trusted maintainer is available, require at least one approval
  and dismiss stale approvals when new commits are pushed.

The container SBOM provenance attestation job runs only on non-pull-request
events. Do not require it as a pull-request status check; the image scan and
SBOM-generation job is the relevant pull-request gate.

## Current configuration and access limitation

The active `DGTS` ruleset was confirmed to apply to all branches and enforce
deletions and non-fast-forward restrictions only. The repository integration
used for this maintenance can read the ruleset, but GitHub denies it access to
the branch-protection administration endpoint and it does not expose a
ruleset-edit operation. Therefore, the additional `main`-specific rules above
must be created by a repository owner or administrator in GitHub Settings;
this document does not claim that they are already enabled.

After configuring the ruleset, open a test pull request and confirm that the
required status checks are selected and that merging is blocked until they
succeed.
