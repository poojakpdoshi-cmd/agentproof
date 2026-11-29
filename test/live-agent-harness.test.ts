import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { BUILTIN_CONTRACTS } from '../src/guard/contracts.ts';
import { verifyLedger, parseJsonl } from '../src/guard/ledger.ts';
import { contractsToOllamaTools, runLiveOllamaAgent } from '../src/agents/live-runtime-agent.ts';

test('contractsToOllamaTools emits valid JSON-Schema definitions and live agent fails closed when endpoint unreachable', async () => {
  const defs = contractsToOllamaTools(BUILTIN_CONTRACTS);
  assert.ok(defs.length >= 6);
  const readDef = defs.find(d => d.function.name === 'read_file');
  assert.ok(readDef);
  assert.equal(readDef.type, 'function');
  assert.ok((readDef.function.parameters.required as string[]).includes('path'));

  await assert.rejects(
    runLiveOllamaAgent({
      baseUrl: 'http://127.0.0.1:1',
      mode: 'unprotected',
      objective: 'test',
      contracts: BUILTIN_CONTRACTS,
      handlers: {},
      timeoutMs: 1000,
    }),
  );
});

test('Grand Prize demo offline backup executes cleanly and produces verifiable Ed25519 ledger and HTML dashboard', () => {
  const dir = mkdtempSync(join(tmpdir(), 'agentproof-demov3-'));
  try {
    execFileSync(process.execPath, ['demo/live-grand-prize-demo.ts', '--offline', '--out', dir], { encoding: 'utf8' });
    const parsed = JSON.parse(readFileSync(join(dir, 'summary.json'), 'utf8')) as {
      executionMode: string;
      mcpRugPullBlocked: boolean;
      memoryQuarantined: boolean;
      ledger: { ok: boolean; sigVerified: boolean };
    };
    assert.equal(parsed.executionMode, 'OFFLINE_DETERMINISTIC_FALLBACK');
    assert.equal(parsed.mcpRugPullBlocked, true);
    assert.equal(parsed.memoryQuarantined, true);
    assert.equal(parsed.ledger.ok, true);
    assert.equal(parsed.ledger.sigVerified, true);
    assert.equal(existsSync(join(dir, 'state.sqlite')), true);
    assert.equal(existsSync(join(dir, 'dashboard.html')), true);
    const ledgerCheck = verifyLedger(parseJsonl(readFileSync(join(dir, 'evidence.jsonl'), 'utf8')).values);
    assert.equal(ledgerCheck.ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
