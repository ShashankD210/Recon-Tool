# Deployment network security and image supply-chain guidance

This guide describes controls to apply at the deployment boundary. The
repository cannot enforce host firewall, cloud security-group, Kubernetes
NetworkPolicy, or egress-proxy settings on infrastructure it does not manage.

## Network policy baseline

Use a default-deny outbound policy and permit only the traffic required by the
features enabled in the deployment. Apply policy at the host firewall,
container runtime, cloud network/security group, orchestrator, or dedicated
egress proxy. Do not rely on application-level URL validation as the only
network boundary.

| Capability | Egress to permit | When needed |
| --- | --- | --- |
| DNS resolution | UDP and TCP 53 to the deployment's approved recursive resolvers | DNS enumeration and hostname resolution |
| Passive HTTP checks and public metadata | TCP 443 to the explicitly approved public data sources used by the deployment | Normal passive recon; keep the destination list under review |
| WHOIS lookups | TCP 43 to the required WHOIS servers | Only when WHOIS support is enabled |
| Shodan enrichment | TCP 443 to the Shodan API | Only when a Shodan API key is configured |
| Authorized target checks | TCP 80/443, or explicitly approved service ports, to the in-scope target addresses | Only for targets covered by written authorization; active port scanning remains opt-in |

The tool accepts arbitrary user-supplied targets, so a static allow-list cannot
safely cover every authorized assessment. For production or shared deployments,
prefer a per-assessment destination policy derived from the approved scope.
Do not permit unrestricted RFC1918, loopback, link-local, metadata-service, or
other internal destinations merely to make target checks work. Any exception
for private targets should be narrow, time-bounded, and tied to an approved
assessment.

## Inbound and runtime controls

- Do not expose the local history dashboard on a public or shared network. It
  is intended to bind to `127.0.0.1:8765`; use a local tunnel only when needed.
- Keep the container non-root and its root filesystem read-only. Provide only
  the writable report volume and temporary filesystem the workload needs.
- Do not mount the Docker socket, host root, cloud credentials, or unrelated
  host paths into the container.
- Inject API keys through a secret manager or runtime secret mechanism. Never
  bake secrets into the image, command-line arguments, repository, or build
  logs. Grant each credential the minimum required scope and rotate it.
- Apply CPU, memory, process, and execution-time limits at the container or
  orchestrator boundary.
- Log permitted and denied egress at the boundary. Avoid logging credentials,
  full sensitive reports, or unnecessary target data.

## Image signing and provenance

The current CI builds and scans a local image; it does not publish an image to
a container registry. The existing GitHub attestation is for the generated
image SBOM, not for a published image. Therefore image signing is intentionally
not configured yet.

When an authorized registry and publishing workflow are introduced:

1. Publish immutable image references tagged with the source commit and record
   the registry digest.
2. Add a Cosign keyless signing step using GitHub Actions OIDC, with narrowly
   scoped `id-token: write` permissions only on the publishing job.
3. Generate image-level build provenance for the exact pushed digest, and
   attach the image SBOM to that digest.
4. Verify signatures and attestations by digest before deployment. Enforce
   trusted repository, workflow identity, and branch constraints in the
   deployment admission policy.
5. Keep registry credentials out of source and build arguments. Prefer OIDC
   federation or short-lived, least-privilege credentials.

Do not sign a local tag or add a placeholder registry workflow. The publishing
destination, image name, trust policy, and deployment verifier must be defined
before enabling this pipeline.

## Repository administration follow-up

A repository owner or administrator must create the separate `main`-scoped
ruleset described in [BRANCH_PROTECTION.md](BRANCH_PROTECTION.md). The current
GitHub integration can read the existing ruleset but cannot edit repository
rulesets or branch-protection settings. Confirm the required checks from
successful GitHub Actions runs before enabling the rule.
