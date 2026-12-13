---
name: benchmark-integrity
description: Keep AgentProof's published benchmark numbers honest when the engine changes. Use before and after any change under src/ that could affect decisions (detectors, firewall, provenance, redaction, contracts, security modules), when re-running benchmarks/eval*, when a result looks too good, or when editing docs/benchmark/*.json or the benchmark reports in docs/agentproof-2/.
---

# Benchmark integrity

AgentProof's claims rest on held-out evaluations run on frozen engine commits. The rules below come
from `docs/agentproof-2/BENCHMARK_INTEGRITY_REPORT.md` and `DECISION_LOG.md` (DEC-004).

## Non-negotiable rules
1. **No post-hoc tuning.** Never change detectors, weights or thresholds because a held-out scenario
   failed. Misses found on a held-out run are recorded as open observations (e.g. `E3-O1`, `E3-O2` in
   `VULNERABILITY_REGISTER.md`), not fixed and re-scored.
2. **Dev and held-out stay separate.** Tune only on development data. `benchmarks/eval2/` is retired
   and is diagnostic data only; never quote it as a result. Never copy held-out scenarios, IDs or their
   phrasings into tests, fixtures or detector patterns.
3. **Frozen means frozen.** A published result names the engine commit it ran on (`4aa2aff` for
   `eval3`, `f08ecb8` for `eval11`). Do not rewrite those commits or their reports.
4. **Outputs are generated, never edited.** `docs/benchmark/*.json` is written by the harness
   (`benchmarks/**/run-eval.ts`, `benchmarks/guard.ts`, ...). Do not hand-edit numbers, and do not
   commit regenerated outputs unless the change is a deliberate, documented re-run.
5. **The harness may not see labels.** A scenario's `label` must not reach the system under test
   (see the `autoRepairSecrets: s.label === 'benign'` leak fixed in Cycle 2). Baselines get a fair,
   documented configuration.
6. **Report honestly.** Confidence intervals, false positives, misses with root causes, environment
   (OS, Node version), and scope caveats (offline deterministic scenarios vs live LLM runs).

## Checking that an engine change does not move results
Use this for every fix that is meant to be behaviour-preserving (ReDoS rewrites, refactors, hardening).

```bash
export PATH=/opt/node24/bin:$PATH            # Node 24 is required
BASE=$(git rev-parse HEAD)                   # or the frozen commit you compare against
PATCHED=$(git stash create); PATCHED=${PATCHED:-HEAD}   # tracked working-tree changes; commit new files first
git worktree add --detach ../ap-base "$BASE"
git worktree add --detach ../ap-patched "$PATCHED"
for t in ../ap-base ../ap-patched; do ln -s "$PWD/node_modules" "$t/node_modules"; done
for t in ../ap-base ../ap-patched; do
  (cd "$t" && for e in 3 4 5 6 7 8 9 10 11 12; do node benchmarks/eval$e/run-eval.ts > /dev/null || echo "eval$e failed in $t"; done
   node --expose-gc benchmarks/guard.ts > /dev/null)
done
node scripts/security/benchmark-diff.ts ../ap-base/docs/benchmark ../ap-patched/docs/benchmark
git worktree remove --force ../ap-base && git worktree remove --force ../ap-patched
```
- Run the harnesses from the tree root: several write to a cwd-relative `docs/benchmark/` path.
- Running them in your own checkout overwrites the committed outputs; if you do, restore them with
  `git restore docs/benchmark` before committing.
- `benchmark-diff.ts` ignores timing, throughput, memory, date and host fields (`VOLATILE_KEY`); any
  remaining difference means the change moved detection results. Exit 0 identical, 1 differences.
- A harness that fails identically on both trees is a pre-existing problem (e.g. the retired `eval2`
  aborts with `MEMORY_SOURCE_FORGERY`, register T-O6): record it, do not fix it in the same change.

## When a change is meant to move results
That is a detector change, not a fix: develop it on dev data (`detection-rule-engineering` skill),
then run a **fresh** held-out evaluation on a newly frozen commit, publish all numbers including
regressions, and keep earlier frozen results and reports unchanged.

## Red flags to stop and raise
- 100% on a new suite, or a large jump without a new mechanism.
- A scenario ID, attacker string or target address from a held-out suite appearing in `src/` or `test/`.
- Baseline systems configured with empty or stub policies.
- Results quoted without the commit, the suite and its size.
