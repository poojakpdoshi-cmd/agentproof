# M21: closing L8 and L9, and rotation design rules

Status: closes the two leaks M20 found (L8, L9) in the research code and writes down the rotation rules
M20 implied. Accounting only, not in the firewall. Simulated only: no real LLM, no paid API, no Adaption.

**Result.** Both leaks are closed with exhaustive checks. L8: the ledger now prices every staged release
itself from a declared public refine code and refuses a staged release without one; the M20 model goes
from 127 views (bound 28) to 3-7 views for refine rates 0.02-0.98. L9: the ledger revokes the old key
before it accepts the release that triggered rotation, and refuses any release presented with a revoked
key; the M20 model goes from 64 views (bound 32) to 8 for key 1 (9 with agent-forced rotation) and 16-24
for key 2. A declared rotation cap holds: never more than cap + 1 keys, and the ledger halts at the cap.
L1-L7 tests still pass.

Code: `src/guard/rotation-ledger.ts` (`stagedReleaseBits`, `KeyLedger`, `ledgerViews`),
`test/rotation-ledger.test.ts` (6 tests). Builds on `src/guard/hard-cap-workflow.ts` (M20).

## 1. L8: the stop/refine decision is charged by the ledger

M20's L8: in a staged chain (host, then path, then file) the agent's choice to stop or refine is visible
but was not charged, so one tool on a 2x2 tree with R = 6, B = 2 gives 127 distinct views against the
bound (R+1)2^B = 28.

Fix: `stagedReleaseBits(tree, leaf, depth, code)` computes the charge from the visible outcome only:
-log2 P(prefix) from the public tree, plus -log2 P(refine) for each level passed and -log2 P(stop) at the
level where the chain stopped, from a declared public refine code. The agent never supplies the decision
cost. It throws when the tree has more than one level and no code is declared, and when the declared
code gives the visible decision probability 0.

Checks (exhaustive):
- M20 model, through the ledger's meter (cap 0, halt at B): 7 / 3 / 7 views at refine rates 0.02 / 0.5 /
  0.98, all rates in 0.02-0.98 within 28. The uncharged version still gives 127 (regression kept).
- 40 random trees (2x2, 3x2, 2x3, 2x2x2) with random refine codes: the ledger's code over "stop at depth d
  with prefix x" sums to exactly 1 (Kraft, 1e-9), and views stay within (R+1)2^B for R = 3, B = 1-3.

## 2. L9: revoke before release

M20's L9: if the old key stays valid for one more release after rotation, that release is charged to
the new key but usable with the old one, so the agent spends the new key's budget on the old key: 64
views of key 1 against the bound 32 (8 outcomes of 3 bits, B = 3, R = 3).

Fix: `KeyLedger.release(keyId, view, bits)` does, in this order:
1. refuse if halted, or if the charge alone passes B (halt);
2. refuse if the presented key was revoked by an earlier release (checked before the trigger, so the
   refusal depends only on the ledger's state, not on this release's outcome);
3. trigger: if the live key's released charge plus this charge would pass B, check the cap, **revoke the
   live key, then issue the next key**;
4. accept the release on the live key only.

Checks (exhaustive; the adversary picks the outcome, whether to present the old key, and whether to force
a rotation, every round):
- The same ledger with a research-only `revocationLag: 1` gives 64 views (M20's leak reproduced through
  the ledger).
- Lag 0: key 1 8 views, key 2 16 (meter only); 9 and 24 with agent-forced rotations; bound 32.
- 6 random outcome codes (3-4 outcomes), R = 4, B = 1-3, keys 1 and 2, with agent-forced rotations and
  old-key attempts: every key within (R+1)2^B.

## 3. Rotation design rules

1. **Trigger from released charges only.** The rotation decision reads the live key's released charge
   and the charge of the release in hand, both public. It never reads the secret or unreleased state, so
   the rotation time carries nothing the outsider could not compute.
2. **Revoke first.** The old key is revoked before the triggering release is accepted, and is refused
   from then on with no grace period. A release is valid under exactly one key. Any lag, even one release,
   reopens L9; a system that cannot revoke at once must halt instead of rotating.
3. **Declared rotation cap.** Agent-forced rotations are not a channel about a live key (a voluntary
   rotation is a stop time, already inside the per-key bound), but each one spends a fresh key's budget.
   So rotations, meter and agent alike, count against a cap declared before the session. Over a session
   at most cap + 1 keys exist, and the outsider learns at most log2((R+1)2^B) bits about each.
4. **At the cap: halt.** No further rotation and no further release; the halt is a public event and is
   counted as a view (it is a stop time). Checked: cap 0-2 gives 1-3 keys at most, views within bound.
5. **Per-key ledger.** For each key: id, what issued it (issue, meter, agent), charge used, releases
   accepted, and the release number at which it was revoked. Every accepted release is on exactly one key.
   This is what an auditor reads to check rules 1-4 after the fact.

Choosing the cap: in M20's workflow every world needed at most 1 rotation per task (0.04-0.75 on
average), so a cap of 1 per task loses no served needs there. The cap should be set from measured
traces before use, as for B.

## 4. L1-L7

Their tests (`usefulness-resolver`, `tool-arguments`, `staged-arguments`, plus `reach-gateway`,
`reach-release`, `charge-breakdown`, `charged-detail`, `hard-cap-workflow`) pass: 52 tests. Full suite
(Node 22): 208 pass, 39 fail, the same 39 environment-related failures as before this branch; the 6 new
tests pass.

## 5. Limits

- Small models only (R <= 6, up to 8 outcomes); the checks are exhaustive there, not a proof for every
  size. The per-key argument (each key's view is a prefix plus a stop time) is the general reason.
- Assumes keys that can be revoked at once and are not in reach before issue; real secret stores may
  need a halt in place of rotation.
- The refine code is declared, not learned here; learning it on secret-independent data (as M15-M20 do
  for other codes) is the next step if staged chains are used at all (M20 found they never help).
- Not wired into the firewall.

## 6. Next

Measure reuse, need levels and rotations per task on real read-only agent traces (offline, no paid API),
then set B and the rotation cap from them, and validate the read boundary before anything enters the
firewall.
