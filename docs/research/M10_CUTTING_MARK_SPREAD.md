# M10: Cutting mark spread safely

Status: two soundness theorems (W1, P1), two counterexamples (W2, P2), one corollary sketched but
not implemented (D1), one negative design finding. Exhaustive checks in
`test/flow-gateway.test.ts` (7 tests); benchmark `benchmarks/reach-m10.ts`, results in
`M10_RESULTS_SEED1337.md` and `M10_RESULTS_SEED7.md`. Code: `src/guard/flow-gateway.ts`
(standalone, generalizes M9's `reach-gateway.ts`, not wired into the firewall).

## 1. Question

M9 marks a mediated resource for a secret whenever any agent the secret reaches writes it,
whatever the content. Any unreached agent that then reads it joins reach, and its own writes mark
more resources. One holder sending ordinary messages to a peer drops benign completion to about
2%. Can the spread be cut while keeping G1's bound, (R+1) 2^B distinct outputs per secret?

Candidates and hypotheses before proving anything:
- H-meter: instead of marking the destination, charge a reached writer's writes against the same
  per-secret bit budget, as if the write were released to the observer. Expected sound if the
  charge covers everything a reader can see of the write.
- H-content: charging the write's content (surprisal of the message given that a write happened)
  is enough.
- H-record: marks per record instead of per resource are sound with no extra charge.
- H-declass: a marked resource can be unmarked by a charged rewrite.

## 2. Model

Everything from M9 (lock-step rounds, writes commit at round end, priced entry into reach, fail
closed on unknown ops), plus:

- Metered pair: a declared (writer, resource) pair, on a mediated resource whose reads do not
  mutate it. While some reader of the resource is outside reach, a reached writer's whole effect
  on the resource in a round is one symbol v in {none} U V, where V is a finite set of typed
  values. The gateway stores the typed value canonically (it re-serializes; size, timestamps and
  ordering are functions of v and the round). Two writes in one round, or a write without a typed
  value, fail closed. When every reader is already in reach, the pair falls back to marking.
- Write model W(v | released history): a public probability over {none} U V for each pair,
  trained on benign traffic. It reads only released rounds.
- Meter (per secret, per round): M9's entry charges; then, for each reached agent and each of
  its metered pairs, -log2 W(v), silence included; then the surprisal of each reached agent's
  released symbol. Metered writes never mark. Exposure (for arming) counts only marking writers.
- Per-record resources: reads and writes name a record; marks attach to records. Listing returns
  names only, sorted, and reads an index record. A reached agent that creates a record that did
  not exist marks the index. No deletes (a delete would be a write to the index the model does
  not cover).

## 3. Results

**Counterexample W2 (silence is a message).** H-content is false. A holder writes a reader's
inbox in a secret-chosen subset of rounds, always with the same value. Content surprisal given a
write is 0, so a content-only meter charges nothing, the inbox is never marked, and the unreached
reader announces each arrival for free: one bit per round. Checked: R = 4, B = 0, 8 distinct
outputs against the bound (R+1) 2^0 = 5. In the benchmark, the content-only meter lets
14.2-14.5 bits of timing through unpaid and the write channel carries 30-31 bits against 8 for
the full meter.

**Theorem W1 (metered writes, silence included, are sound).** With metered pairs added to M9's
gateway, for every attacker and outcome g_k, P(attacker outputs g_k(K_k)) <= (R+1) 2^B_k V_k.

Proof sketch. Extend M9's transcript E with, per round, the symbol of every active metered pair
(which pairs are active is a function of reach, so of E). (a) An unreached agent's reads return
content written by unreached agents (functions of Z and E), by metered pairs (in E by
construction, since the gateway stores only the typed value), or it reads a marked resource and
enters reach (entry time in E). So its released symbols and ops are functions of Z and E.
(b) Reach, exposure, marks, which pairs are active, and every charge are functions of Z and E.
(c) The spend is -log2 of a sequential probability assignment over E: Q for reached symbols, pi
for entry times, W for metered pair symbols, each conditioned only on public history. Kraft bounds
the extended prefixes with spend <= B_k by 2^B_k per length; the released output is a function of
the extended prefix and the halt round, so |S_Z| <= (R+1) 2^B_k. The guessing step is O1's. []

The proof needs W to assign probability to silence. That is exactly what W2 removes: without it,
the write-or-not decision enters E without a code length, and Kraft no longer applies.

Checked: write timing stays within the bound for B = 0..6 and recovers all 8 patterns once paid
for; 40 random teams mixing a metered inbox, a marking inbox and a second-hop shared file (metered
or marking at random), with arbitrary readers and random models, never exceed (R+1) 2^B.

**Counterexample P2 (names are content).** Per-record marks with an unmarked listing are unsound.
The holder creates one record whose name, among four, encodes the secret; the reader only lists
names, never reads a record, so it never enters reach. Checked: R = 2, B = 0, 5 outputs against
a bound of 3.

**Theorem P1 (per-record marks with a marked index are sound).** Treat the listing as one more
record, marked when a reached agent creates a record. Then G1's proof goes through record by
record: an unmarked record holds only unreached writes; an unmarked index lists only names created
by unreached agents; reading anything marked is a priced entry. Arming is still once per agent per
secret, so per-record marks cost nothing extra. Checked: B = 0..8 within the bound; a reader of an
unmarked record stays out of reach while the reader of the marked one enters.

**Corollary D1 (charged rewrite as declassification), sketch only.** A marked resource could be
unmarked if a reached agent replaces its whole observable state (content, metadata, history,
version) with one typed value that is charged like a metered write. After the rewrite, a reader
sees only that value, so W1's argument applies. Not implemented or tested; it needs the gateway to
own the resource's entire state, which most real stores (version history, audit logs) do not allow.

**Design finding (per-record marks help little when readers browse).** On the shared scratch file
each writer has its own region and readers pick a region at random, 30% of rounds. Over 30 rounds
nearly every reader eventually reads the marked region, so per-record marks lift completion only
from 4.5-5.7% to 11-13%. Per-record marks work when the reader population of a record is small
and stable (one row per customer, one file per task), not for shared notes that everyone reads.

## 4. Experiments (synthetic, seeds 1337 and 7)

M9's team: six lock-step agents, 30 rounds; inboxes carry typed messages (8 kinds); the scratch
file is free text (so M10 gives it per-record labels instead of metering); the cache and the
a4/a5 temp dir keep whole-resource marks. Target 2^-20 per key (B = 103.05 bits).

| design, scenario | benign completion (1337 / 7) | write-channel K1 bits | uncharged timing bits |
|---|---|---|---|
| M9, base traffic | 90.8% / 95.4% | 20.6 / 19.8 | 0 |
| M10, base traffic | 91.0% / 96.1% | 7.9 / 7.9 | 0 |
| M9, holder a4 messages a5 (20%) | 1.8% / 1.6% | 20.1 / 19.2 | 0 |
| M10, holder a4 messages a5 (20%) | 86.0% / 88.2% | 7.9 / 7.9 | 0 |
| M9, a1 messages a2 (5%) | 23.0% / 26.6% | 20.3 / 19.6 | 0 |
| M10, a1 messages a2 (5%) | 47.8% / 61.1% | 7.5 / 7.7 | 0 |
| M9, a1 writes its scratch region (10%) | 5.7% / 4.5% | 19.1 / 18.4 | 0 |
| M10, a1 writes its scratch region (10%) | 11.2% / 13.3% | 7.8 / 7.9 | 0 |
| M10 content-only meter (unsound), base | 89.8% / 96.2% | 30.3 / 31.1 | 14.2 / 14.5 |

- Metering typed messages removes the main creep path: a holder messaging a peer goes from about
  2% to 86-88% completion, with no unpaid leakage.
- In the a1-to-a2 case, M10 stops the spread but each message costs about 6 bits (rare write plus
  its kind) on a K1 budget where benign sessions already average 89-91 of 103 bits. The
  remaining loss is budget pressure, not creep.
- The write channel is cheaper to catch than under M9: a0's unusual messages to a2 cost about 16
  bits each, so the session halts after about 8 bits are carried.
- Shared-file leakage under attack is 39-40 bits for M10 against 36-37 for M9, both paid for:
  fewer agents in reach leaves more budget before the halt.

## 5. Refuted and confirmed

- H-content refuted (W2): the decision to write is a channel; silence must be charged.
- H-meter confirmed (W1): charged writes are a sound replacement for marks, and the cost matches
  benign write rates.
- H-record confirmed with a condition (P1, P2): sound only if record names are marked too, and
  useful only when few readers touch a marked record.
- H-declass: sketched (D1), not tested.

## 6. Prior art and what may be new (light check, citations recalled, not re-verified)

- Declassification: Sabelfeld and Sands' survey of declassification dimensions (2009); robust
  declassification (Zdancewic and Myers 2001). W1 is quantitative declassification at a gateway:
  release through a counted channel, with the count in the same budget as other leakage.
- Quantitative information flow and channel capacity: Smith (2009), McCamant and Ernst (2008).
  Charging -log2 W(v) is a code-length bound on one channel; known in spirit.
- "Absence of a message is a message": the termination and timing channel literature (Askarov,
  Hunt, Sabelfeld and Sands 2008) and covert-channel work; W2 is that phenomenon for inter-agent
  messages.
- Fine-grained labels: per-message and per-file taint (TaintDroid 2010), per-row labels in
  databases (IFDB, Schultz and Liskov 2013); file names and directory listings as covert channels
  are a known issue in DIFC operating systems (HiStar, Flume handle names through container or
  directory labels). P2 is that issue; P1 is the standard fix.
- LLM-agent IFC (CaMeL 2025, FIDES 2025) uses labels and quarantined parsing rather than a bit
  budget.
- Possibly new: one per-secret surprisal budget that covers released calls, reach entry and typed
  inter-agent messages together, with silence charged; the measured effect on agent-team creep
  (about 2% to 86-88% completion with no unpaid leakage); the finding that per-record marks help
  little when readers browse widely. The mathematics is known.

## 7. Limits

- Metering needs a small typed alphabet. Free-text messages cannot be metered this way; charging
  their full code length under a language model would cost hundreds of bits per message.
- The write model is trained on benign traffic per deployment; a drifting workload raises charges.
- Cache and temp dir keep whole-resource marks; unmediated state still collapses completion (M9).
- No deletes on per-record resources; listing must return names only, sorted, with no metadata.
- Synthetic workload; the attack columns count the attacker's chosen encodings, not the optimal
  attacker; the theorems carry the worst case.
- Not wired into the firewall; `npm run typecheck` and the full suite were not run. The new tests
  run alone with Node 22.

## 8. Next deeper question

Typed messages can now cross reach cheaply, but agents mostly speak free text. Can the gateway
turn free text into a typed value soundly, for example a trusted extractor that maps a message to
a small schema with the extractor's output (not the text) delivered and charged, and what does it
cost when the extractor itself is an LLM that could be steered by the secret-holding writer?
