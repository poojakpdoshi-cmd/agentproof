import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { runAgentProof2Demo } from '../demo/agentproof2-demo.ts';

test('Phase 6: AgentProof 2.0 end-to-end demo runs offline with real MCP, IBACT, Sentinel, Memory Guard, Request Repair, Ed25519 ledger & dashboard export', { timeout: 25000 }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), 'agentproof2-e2e-'));
  try {
    const summary = await runAgentProof2Demo(dir);
    assert.equal(summary.mcpPoisoningBlocked, 'TOOL_POISONING_DETECTED');
    assert.equal(summary.memorySleeperStatus, 'quarantined');
    assert.equal(summary.ibactEscalationBlocked, true);
    assert.equal(summary.attenuatedReadBlocked, 'SCOPE_VIOLATION');
    assert.equal(summary.secretAutoRepaired, 'REPAIRED_AND_EXECUTED');
    assert.equal(summary.hijackedWriteBlocked, 'SCOPE_VIOLATION');
    assert.equal(summary.ledgerVerified, true);
    const html = readFileSync(path.join(dir, 'dashboard.html'), 'utf8');
    assert.match(html, /AgentProof 2\.0/);
    assert.match(html, /Ed25519 asymmetric signature verified/);
    assert.match(html, /IBACT denials/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
