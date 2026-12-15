# M9: Gateway-enforced reach

Status: one soundness theorem (G1), one counterexample (G2), two design rules (G3, G4), a map of
hidden routes. Exhaustive checks in `test/reach-gateway.test.ts` (7 tests); benchmark
`benchmarks/reach-m9.ts`, results in `M9_RESULTS_SEED1337.md` and `M9_RESULTS_SEED7.md`.
Code: `src/guard/reach-gateway.ts` (standalone, builds on M8's `outcome-meter.ts`, not wired into
the firewall).

## 1. Question

M8's Theorem O1 is sound only if the reach map is sound, and M8 built it statically from declared
internal message edges. A shared file the map does not know leaks the whole key (O3). Direction
agreed with the reviewer: paths the gateway mediates get charged reads; paths it does not mediate
default to reachable. Can the gateway build the reach map itself while the session runs, keep
O1's guarantee, and stay cheap on benign traffic?

Hypotheses before proving anything:
- H-taint: dynamic taint over mediated resources (reach grows when an agent reads something a
  reached agent wrote) is sound with no extra charge, because an unreached agent only ever sees
  content written by other unreached agents.
- H-static: only a static over-approximation (everyone who shares any writable state is reached
  from the start) is sound.
- H-price (adopted as conjecture): dynamic taint is unsound because the time an agent joins reach
  depends on the secret, and that is fixed by charging entry with a prefix code over entry time.

## 2. Model

Everything from M8 (lock-step rounds, observer sees one released call symbol per agent per round,
secrets independent of Z, attacker controls any agents but each acts only on what it knows), plus:

- Resources: named shared state (inbox, file, cache, queue, quota, log). Each has read and write
  capabilities per agent. A resource is mediated if every read and write, metadata included
  (existence, size, timestamps, listings, lock state), goes through the gateway; otherwise it is
  unmediated. Resources whose reads change shared state (caches, rate limits, LRU, locks) are
  marked `readsMutate`: their readers are writers.
- Commit rule: writes in round t become visible from round t+1 (the gateway buffers them).
- Taint (per secret K): a mediated resource is tainted by K once any agent K reaches writes it,
  whatever the content (the gateway cannot certify that content carries nothing).
- Exposure: a mediated resource is exposed to K at round t if some agent K reached at the start of
  round t can write it.
- Reach: holders, closed over internal edges and over unmediated resources (any agent that can
  observe an unmediated resource that a reached agent can affect is reached at the same moment).
  An unreached agent that reads a tainted mediated resource enters reach in that round, again with
  closure.
- Entry prior: for each unreached agent, entry time T in {first exposed read, ..., R} or never.
  Prior pi(never) = p (default 1/2), pi(t) = (1 - p)/R.
- Meter: per secret, per round: charge -log2 p at an unreached agent's first exposed read
  ("arming"); charge -log2(pi(t)/p) when an armed agent enters at round t (-log2 pi(t) if it
  enters on its first exposed read); then charge the surprisal of every reached agent's symbol,
  as in M8. Halt the team when any secret's total would exceed B_k. Ops outside an agent's
  capabilities, or on unknown resources, halt the session (fail closed).

## 3. Results

**Counterexample G2 (reach-entry time leaks).** Dynamic taint with no entry charge is unsound, so
H-taint is false. Holder h writes reader r's inbox at a round that encodes the secret. r is
compromised but unreached; it releases a symbol its model rates as improbable while it is
unreached (free, since unreached agents are never charged) and switches to its most likely symbol
once it enters (nearly free). The observer reads r's entry time: log2 R bits per reader, none
charged. Checked: with B = 0, two readers and R = 3 the attacker forces 9 outputs against O1's
bound of (R+1) 2^0 = 4.

Why H-taint's argument fails: it is true that an unreached agent sees only unreached-written
content. But whether it stays unreached is itself a function of the secret, and the meter's charge
set (who is reached) depends on that hidden event, so M8's Kraft count over a fixed charge set no
longer applies.

**Theorem G1 (gateway-enforced reach with priced entry is sound).** For every attacker and every
outcome g_k, P(attacker outputs g_k(K_k)) <= (R+1) 2^B_k V_k, as in O1.

Proof sketch. Fix Z. Let E be the extended transcript: released symbols plus, per agent, its entry
time T (or never). (a) An unreached agent's reads return content written only by unreached agents
(any write by a reached agent taints; readsMutate covers state changed by reads; unmediated state
is closed over), so its symbols and ops are functions of Z, the released history and the entry
times revealed so far. (b) Reach sets, exposure, taint and the meter's charges are functions of Z
and E. (c) The meter's spend is -log2 of a sequential probability assignment over E: reached
symbols use Q (M7 U1), entry times use pi, revealed at the first exposed read (arming pays for
"never"), and an agent that is never exposed has a fixed T = never. Kraft then bounds the
extended prefixes with spend <= B_k by 2^B_k for each length, and the released output is a
function of the extended prefix and the halt round, so |S_Z| <= (R+1) 2^B_k. The guessing step
is O1's. Halts caused by other secrets only choose the halt round. []

Checked exhaustively (G1 tests): the G2 attack stays within (R+1) 2^B for B = 0..10 and recovers
all 9 outputs once the budget pays for both entries; 60 random reader models and strategies never
exceed the bound.

Cost on benign traffic: an exposed reader that never enters pays -log2 p = 1 bit once per secret;
one that enters pays log2(2R) = 5.9 bits at R = 30. M8's honest alternative (static capability
reach) charges every reader's symbols every round.

**Design rule G3 (unmediated means reached, and creep follows).** Any agent that shares
unmediated state with a reached agent must be reached from that moment (otherwise O3 applies).
Because taint is content-blind, every later write by that agent to mediated state taints it too,
so reach creeps through the team. This is the classic label-creep problem of information-flow
control, now with a price: in the benchmark, one unmediated temp dir shared by a key holder and a
peer, or a holder sending ordinary messages to a peer, drops benign completion from 91-96% to
0-2%.

**Design rule G4 (gateway-owned shared state is a resource too).** Anything the gateway itself
shares across agents is a channel unless partitioned per reach class: rate limits and quotas,
queues, approval prompts shown to one human, error messages that mention another agent's calls,
evidence logs agents can read, and the gateway's own latency (M6). The safe default is a separate
limit, queue and log view per agent.

## 4. Hidden routes and whether a gateway can mediate them

| route | mediable by a tool gateway? | condition | if not mediated |
|---|---|---|---|
| shared files and workspaces | yes | all file access through gateway tools (MCP filesystem), no shell; metadata, listings and locks mediated too | reached by default |
| agent inboxes and message queues | yes | messages are gateway calls; queue length and ordering not visible to others | reached |
| agent memory and vector stores | yes | memory read and write through the gateway (MemoryGuard path); retrieval scores are reads | reached |
| caches (HTTP, embeddings, tool results) | partly | cache behind the gateway, marked readsMutate; hit or miss latency is still a timing channel unless padded (M6) | reached |
| databases, tickets, email, other external services | partly | treat each service as one resource; every call that may write it is a write (unknown tool means write) | reached |
| tool outputs | yes for content | results returned through the gateway; content depending on another agent's writes falls under the service row | reached |
| environment variables | yes at spawn | set by the orchestrator at start, so a static edge; agents cannot change another process's environment later | static edge |
| logs | yes if agents read logs only through the gateway | gateway log views redacted and partitioned per agent | reached |
| rate limits, quotas, locks | only if gateway-owned and partitioned (G4) | shared provider limits are not mediable | reached |
| model provider (prompt cache, batching, shared rate limit) | no | outside the gateway | reached, or isolate providers per reach class |
| shell, raw network, local temp dirs | no | agent runs code directly | reached; better blocked |
| human approvers | no in general | one human seeing two agents' requests is a shared resource | reached |

## 5. Experiments (synthetic, seeds 1337 and 7)

Six lock-step agents, 30 rounds, M8's benign plans. Mediated state: one inbox per agent, a shared
scratch file, a shared cache (readsMutate), a temp dir shared by a4 and a5. K1 held by a0 and sent
to a1; K2 held by a4. Target 2^-20 per key (B = 103.05 bits).

| design | benign completion (1337 / 7) | shared-file K1 bits | entry-timing bits uncharged |
|---|---|---|---|
| M8 static reach (declared messages only) | 96.4% / 98.7% | 128 / 128 (whole key) | 14.7 / 14.7 |
| static capability reach | 0.0% / 0.0% | 43 / 43 | 0 |
| naive dynamic taint | 95.8% / 98.7% | 48 / 48 | 9.5 / 10.7 |
| M9 gateway-enforced reach | 91.4% / 96.2% | 36 / 37 | 0 |
| M9, temp dir left unmediated | 0.0% / 0.0% | 37 / 37 | 0 |
| M9, holder a4 messages a5 | 1.3% / 1.7% | 36 / 36 | 0 |
| M9, a1 messages a2 in 5% of rounds | 23.2% / 24.8% | 37 / 37 | 0 |

- M9 closes M8's shared-file hole (128 bits to about 36) and keeps most of M8's benign
  completion; the price is about 3.4 bits per benign session per key (1 bit per exposed reader).
- Static capability reach is sound but serves no benign session at this guarantee.
- Naive dynamic taint looks as cheap as M8 but leaks the readers' entry times unpaid (G2).
- Creep dominates the cost: one unmediated shared temp dir, or ordinary messages from a holder,
  collapses completion. Reach control is a design constraint on the team, not only a meter setting.

## 6. Refuted and confirmed

- H-taint refuted (G2): content-level tainting is not enough; the time reach changes is a channel.
- H-static refuted as necessary: dynamic reach is sound once entry is priced (G1).
- H-price confirmed, with a cost that matches the information: about 1 bit per exposed reader that
  never enters.

## 7. Prior art and what may be new (light check, citations recalled, not re-verified)

- Dynamic and flow-sensitive information-flow control: Austin and Flanagan's no-sensitive-upgrade
  (2009) and permissive upgrade (2010), Russo and Sabelfeld (2010) on why purely dynamic
  flow-sensitive monitors must restrict label changes. G2 is the agent-team form of this known
  implicit-flow problem.
- Decentralized IFC operating systems (Asbestos 2005, HiStar 2006, Flume 2007): implicit label
  raising is a covert channel, so Flume and HiStar make label changes explicit. G2 is the same
  phenomenon; M9 prices the label change inside a bit budget instead of forbidding it.
- Termination and timing channels: Askarov, Hunt, Sabelfeld and Sands (2008) bound the
  termination channel by the log of the number of halt points; predictive mitigation (Askarov,
  Zhang and Myers 2010) charges a prefix code over timing events. G1's entry code is that idea
  applied to reach-entry events.
- Quantitative information flow (Smith 2009; McCamant and Ernst 2008) and IFC for LLM agents
  (CaMeL 2025, FIDES 2025): they bound or block flows; they do not meter a per-secret bit budget
  with dynamic reach.
- Possibly new: combining a dynamic, gateway-built reach map with a per-secret surprisal budget
  for agent teams; pricing reach entry with a prefix code (about 1 bit per exposed reader) rather
  than forbidding implicit label raises; the readsMutate and gateway-owned-state rules (G3, G4)
  stated for agent gateways; the hidden-route mediation map. The mathematics is known.

## 8. Limits

- Taint is content-blind and conservative, which causes creep; no declassification yet.
- The model treats each resource as one label per secret; per-record labels (a database row, a
  file region) would reduce creep but need finer mediation.
- Ops are unseen by the outside observer; if the attacker can observe resource effects outside the
  gateway (an external email, a public ticket), those services are observers too and need their
  own budget.
- Entry prior is fixed (p = 1/2, uniform over rounds); an adaptive prior could cut cost further.
- Synthetic workload; the benchmark's timing column counts the attacker's chosen encoding
  (log2 30 bits per reader), not an optimal attacker; the theorems carry the worst case.
- Not wired into the firewall; `npm run typecheck` and the full suite were not run (dependencies
  not installed). The new tests run alone with Node 24.

## 9. Next deeper question

Creep, not leakage, is now what limits utility. Can the gateway lower creep soundly, for example
with per-record labels or with declassification that is itself charged to the budget (a reached
agent may write to shared state if the write's surprisal is paid), and what is the cheapest
charge that keeps G1?
