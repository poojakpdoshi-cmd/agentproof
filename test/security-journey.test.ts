import assert from 'node:assert/strict';
import test from 'node:test';
import { renderSecurityJourney, runSecurityJourney } from '../demo/security-journey.ts';

test('one task passes all four enforcement boundaries and blocks bypass attempts', async () => {
  const report = await runSecurityJourney('alpine:3.22.2@sha256:' + 'a'.repeat(64), 'agentproof-intentionally-unavailable-docker');
  assert.deepEqual(report.steps.map(step => step.observed), [
    'executed', 'identity:CREDENTIAL_REPLAY', 'identity:TASK_MISMATCH', 'quarantined',
    'mcp:TOOL_DEFINITIONS_CHANGED', 'execution:ISOLATION_UNAVAILABLE',
  ]);
  assert.equal(report.checks.reportToolCalls, 1, 'denied calls never reach the report tool');
  assert.equal(report.checks.activeMemoryEntries, 1);
  assert.equal(report.checks.quarantinedMemoryEntries, 1);
  assert.equal(report.checks.mcpStatusAfterOperatorApproval, 'trusted');
  const html = renderSecurityJourney(report);
  assert.match(html, /6 of 6 expected outcomes observed/);
  assert.match(html, /MCP tool definition changes/);
});
