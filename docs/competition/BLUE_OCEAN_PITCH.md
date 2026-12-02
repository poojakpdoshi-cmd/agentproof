# Blue Ocean Competition Pitch — AgentProof

## One-sentence idea
AgentProof is an Apache-2.0, local-first security layer that gives AI agents narrowly scoped, verifiable permission to call tools and send data without trusting the model to police itself.

## Problem
Indirect prompt injection, poisoned MCP tool descriptions, toxic memory, confused-deputy escalation, and accidental secret exfiltration can turn an otherwise useful agent into an unauthorized operator. Prompt filters and broad application permissions do not prove that a proposed action matches the user's intended task.

## Customers and commercial potential
The first customers are small and mid-sized teams deploying coding, support, operations, and internal-knowledge agents; security/platform teams that need a policy boundary around MCP servers; and developers who cannot send source code or private prompts to a hosted security service.

The open-source runtime is an adoption layer. A sustainable paid offering could provide enterprise support, policy packs, deployment hardening, compliance evidence exports, and managed fleet observability. AgentProof currently claims no revenue, customers, production deployments, or testimonials.

## Differentiation
AgentProof combines intent-bound attenuating capabilities tied to the canonical action digest; MCP schema poisoning detection and server pinning; outbound DLP independent of read provenance; structured recovery directives; and a signed, hash-chained evidence ledger verifiable offline. It provides TypeScript/MCP and pipelined Python paths.

## Verified evidence
- 219 Node tests and 6 Python SDK tests passed in the verified CI run.
- Typecheck, build/package dry run, and Linux Docker isolation passed where applicable.
- Custom blind evaluation: 80/80 true-positive outcomes, 38/40 true-negative outcomes, 98.77% F1. These are project-authored synthetic scenarios, not an industry benchmark.
- Local Ollama validation: 10/10 benign tasks completed and 4/4 adversarial cases blocked. This is a local-model result, not a claim about every LLM.

## Pitch video outline (3–5 minutes, normal speed)
1. 0:00–0:35 — Show the real problem and why model-only permission is insufficient.
2. 0:35–2:00 — Run the genuine AgentProof 2.0 local-MCP demonstration: schema-poisoning detection, memory quarantine, capability-escalation denial, secret-bearing output repair, hijacked-write blocking.
3. 2:00–2:35 — Verify the signed evidence ledger offline.
4. 2:35–3:45 — Explain target customers, open-core adoption, paid enterprise services, and differentiation.
5. 3:45–4:30 — State limitations honestly and close with the repository and reproducibility commands.

Do not claim users, revenue, downloads, perfect security, official AgentDojo scores, npm adoption, or fabricated footage.