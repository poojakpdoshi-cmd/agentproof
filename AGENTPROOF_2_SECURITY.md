# AgentProof 2.0 security modules

This branch adds four opt-in enforcement modules on top of commit `5affdc8`. The branch preserves
the 28 November AgntID evidence unchanged. This is **post-event development**: the official challenge
deadline was 28 November 2026 at 3 PM IST, so these changes must not be described as part of the
original submission. The official guide permits AI coding assistants and existing projects, but does
not grant a post-deadline amendment window: <https://agntid-ai.github.io/agntid-hackathon/nov-28/>.

## Implemented boundaries

| Module | Enforcement | Important limit |
| --- | --- | --- |
| Identity Shield | Ed25519 JWT/JWS through pinned `jose` 6.2.18; exact issuer, audience, task and scope checks; maximum lifetime; one-use JWT IDs; credential and subject revocation; key removal | The embedding service must protect issuer private keys and invoke `verifyAndConsume` immediately before the protected operation. In-memory replay/revocation state is process-local. |
| MCP Sentinel | An operator explicitly approves a server transport identity and the canonical digest of its complete advertised tool definitions. Any identity, schema, description, annotation, addition or removal drift causes persistent fail-closed quarantine until a new approval. | A pin proves that the observed advertisement is unchanged. It does **not** prove what the server actually does. Contain untrusted server code separately. |
| Memory Guard | Policies bind tenant, session, namespace and principals. Untrusted provenance is quarantined by source; reads expose only active versions; a distinct promoter can promote or roll back while retaining history. | It does not classify text as safe or solve semantic poisoning. The included store is in-memory; production durability and multi-process concurrency need a transactional adapter. |
| Secure Execution Sandbox | A Docker-only executor uses a digest-pinned image, no network, read-only root filesystem, non-root UID, all capabilities dropped, no-new-privileges, no host mounts, bounded memory/CPU/PIDs/files/output, writable no-exec tmpfs, timeout and container kill. No host fallback exists. | Docker must already be available and the pinned image must already be present. This does not protect a caller that can bypass AgentProof and invoke host tools or Docker directly. Do not put host secrets in the image. |

Exports are in `src/security/index.ts`. The sandbox also implements the existing firewall `Executor`
interface as `DockerSandboxExecutor`, so an approved `execute_command` can be routed through the
container boundary without a direct host-process fallback.

## Sandbox threat model

The protected asset is the host running an untrusted command. The trusted computing base includes
the host kernel, Docker Engine, the operator-selected digest-pinned image, AgentProof policy and this
executor. The agent controls only the command string and optional bounded stdin. It cannot select
Docker flags, images, environment variables, mounts or network mode.

Direct bypass is prevented only inside an integration that gives the agent the firewall plus
`DockerSandboxExecutor` as its sole execution capability. A separately exposed shell, Docker socket,
MCP server process, host filesystem API or container-management credential is outside this boundary
and defeats it. Privileged containers, host namespaces, host mounts and Docker-socket mounts are not
supported. Backend probe failure, an unpinned image, invalid limits, startup failure, output overflow
or timeout all fail closed.

## Verification

- `npm run typecheck` checks strict TypeScript.
- `npm run test:security-modules` covers valid paths and adversarial issuer/audience/task/scope,
  replay, revocation, signature, definition drift, accessors, cross-tenant/session access,
  self-promotion, hostile command arguments and unavailable isolation.
- `npm test` runs the full offline regression suite. On Windows hosts that cannot create the
  junction fixture, that single host-capability test is reported as skipped rather than failing
  before it can exercise AgentProof.
- `npm run test:sandbox:docker` is a real Docker integration test. Linux CI pulls a small test image
  by its pinned repository digest, then observes non-root execution, a read-only root, writable
  tmpfs, no Docker socket, no inherited host secret marker, no non-loopback interface, and timeout.
- `npm run benchmark:security-modules` reports synthetic local latency for identity issue/verify,
  MCP snapshot verification, memory writes and sandbox policy construction. It does not substitute
  for the Docker isolation test.

## Operational limitations

- Replay and revocation data, MCP approvals/quarantine, and memory versions are in-memory reference
  stores. A production integration needs durable, atomic storage shared by all replicas.
- Identity verification uses an unverified issuer/key header only to select a preconfigured key;
  authorization happens only after Ed25519 signature and registered-claim verification.
- Revocation is checked locally. There is no OCSP-like remote status service.
- MCP tool-description integrity cannot attest server binaries, dependencies, runtime side effects,
  DNS behavior or responses.
- Memory trust comes from authenticated provenance and operator policy, not a text classifier.
- Docker default seccomp and namespaces are relied on. Stronger multi-tenant hostile-code isolation
  may require a VM or microVM backend, which this branch does not implement or claim.
- No paid service, live third-party attack, privileged container or production deployment is used.
