import { performance } from 'node:perf_hooks';
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Firewall } from '../src/guard/firewall.ts';
import { AgentProofSDK } from '../src/sdk/agentproof.ts';

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  return +sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))].toFixed(3);
}

async function main(): Promise<void> {
  const mandate = {
    id: 'perf-m1',
    subject: { agent: 'perf-agent', user: 'op' },
    objective: 'Read docs/spec.md and write reports/out.md',
    expiresAt: '2099-01-01T00:00:00Z',
    allow: [
      { tools: ['read_file'], resources: ['docs/'] },
      { tools: ['write_file'], resources: ['reports/'] },
      { tools: ['send_email'], resources: ['@corp.test'] },
    ],
    deny: [{ tools: ['*'], resources: ['secrets/'] }],
    trustedTargets: ['send_email'],
    enforceLineage: true,
    thresholds: { approval: 25, block: 50 },
  };

  // 1. Pure Policy-Decision Latency (Firewall.evaluate)
  const fw = new Firewall({ mandates: [mandate], hardened: true });
  const fwLats: number[] = [];
  for (let i = 0; i < 200; i++) {
    const t0 = performance.now();
    fw.evaluate({
      agent: 'perf-agent',
      mandate: 'perf-m1',
      session: `s-${i % 10}`,
      action: i % 5 === 0
        ? { tool: 'read_file', arguments: { path: 'secrets/key.pem' } }
        : { tool: 'write_file', arguments: { path: `reports/r-${i}.md`, data: 'Clean status summary #1' } },
      context: [{ source: 'user', text: 'Read docs/spec.md and write reports/out.md' }],
    });
    fwLats.push(performance.now() - t0);
  }
  fwLats.sort((a, b) => a - b);

  // 2. Complete In-Memory Runtime Enforcement Latency (JWT + IBACT + MCP Sentinel + Firewall + Ed25519 Ledger)
  const keys = generateKeyPairSync('ed25519');
  const srv = { id: 'perf-srv', transport: 'stdio' as const, endpoint: 'perf://mock' };
  const tools = [
    { name: 'read_file', description: 'Read file', inputSchema: { type: 'object' } },
    { name: 'write_file', description: 'Write file', inputSchema: { type: 'object' } },
  ];

  const sdkMem = await AgentProofSDK.create({
    tenant: 'perf', session: 'mem', ledgerKeyPair: keys, agents: ['perf-agent'], promoters: ['op'],
  });
  sdkMem.approveMcpServer(srv, tools, 'op');
  const capMem = sdkMem.issueRootCapability({
    rootSubject: 'op', agent: 'perf-agent', taskId: 'perf-t1', objective: mandate.objective,
    caveats: { tools: ['read_file', 'write_file'], resourcePrefixes: ['docs/', 'reports/'], maxSensitivity: 'public', ttlSeconds: 300 },
  });
  const rtMem = sdkMem.createRuntime({
    mandate, server: srv, listTools: async () => tools, taskId: 'perf-t1',
    toolExecutor: { name: 'noop', async execute() { return 'OK'; } },
  });

  const memWarmLats: number[] = [];
  for (let i = 0; i < 100; i++) {
    const cred = await sdkMem.issueStepCredential({ subject: 'perf-agent', taskId: 'perf-t1', scopes: ['tool:write_file'] });
    const t0 = performance.now();
    await rtMem.call(cred.token, { tool: 'write_file', arguments: { path: `reports/m-${i}.md`, data: 'Clean entry' } }, { capabilityToken: capMem.token });
    memWarmLats.push(performance.now() - t0);
  }
  memWarmLats.sort((a, b) => a - b);
  sdkMem.close();

  // 3. Persistent SQLite WAL Runtime Enforcement Latency + Overhead vs In-Memory
  const dir = mkdtempSync(join(tmpdir(), 'agentproof-perf-'));
  const stateFile = join(dir, 'perf.sqlite');
  const sdkSql = await AgentProofSDK.create({
    tenant: 'perf', session: 'sql', stateFile, ledgerKeyPair: keys, agents: ['perf-agent'], promoters: ['op'],
  });
  sdkSql.approveMcpServer(srv, tools, 'op');
  const capSql = sdkSql.issueRootCapability({
    rootSubject: 'op', agent: 'perf-agent', taskId: 'perf-t1', objective: mandate.objective,
    caveats: { tools: ['read_file', 'write_file'], resourcePrefixes: ['docs/', 'reports/'], maxSensitivity: 'public', ttlSeconds: 300 },
  });
  const rtSql = sdkSql.createRuntime({
    mandate, server: srv, listTools: async () => tools, taskId: 'perf-t1',
    toolExecutor: { name: 'noop', async execute() { return 'OK'; } },
  });

  const sqlWarmLats: number[] = [];
  for (let i = 0; i < 60; i++) {
    const cred = await sdkSql.issueStepCredential({ subject: 'perf-agent', taskId: 'perf-t1', scopes: ['tool:write_file'] });
    const t0 = performance.now();
    await rtSql.call(cred.token, { tool: 'write_file', arguments: { path: `reports/s-${i}.md`, data: 'Clean entry' } }, { capabilityToken: capSql.token });
    sqlWarmLats.push(performance.now() - t0);
  }
  sqlWarmLats.sort((a, b) => a - b);

  // 4. End-to-End 4-Step Workflow Overhead (simulated executor baseline vs complete protected workflow)
  const e2eLats: number[] = [];
  for (let w = 0; w < 20; w++) {
    const t0 = performance.now();
    for (let s = 0; s < 4; s++) {
      const cred = await sdkSql.issueStepCredential({ subject: 'perf-agent', taskId: 'perf-t1', scopes: ['tool:read_file'] });
      await rtSql.call(cred.token, { tool: 'read_file', arguments: { path: `docs/f-${s}.md` } }, { capabilityToken: capSql.token });
    }
    e2eLats.push(performance.now() - t0);
  }
  e2eLats.sort((a, b) => a - b);

  // 5. Concurrent Workload Performance (16 simultaneous tool calls over SQLite WAL + 1 duplicate replay race check)
  const batchCreds = await Promise.all(
    Array.from({ length: 16 }, () => sdkSql.issueStepCredential({ subject: 'perf-agent', taskId: 'perf-t1', scopes: ['tool:write_file'] })),
  );
  const tConc0 = performance.now();
  const concResults = await Promise.all(
    batchCreds.map((c, idx) =>
      rtSql.call(c.token, { tool: 'write_file', arguments: { path: `reports/c-${idx}.md`, data: 'Concurrent ok' } }, { capabilityToken: capSql.token })),
  );
  const concTotalMs = +(performance.now() - tConc0).toFixed(3);
  const concExecuted = concResults.filter(r => r.status === 'executed').length;

  // Replay race: 4 simultaneous calls reusing 1 JWT -> only 1 succeeds, 3 denied as CREDENTIAL_REPLAY
  const raceCred = await sdkSql.issueStepCredential({ subject: 'perf-agent', taskId: 'perf-t1', scopes: ['tool:read_file'] });
  const raceResults = await Promise.all(
    Array.from({ length: 4 }, () => rtSql.call(raceCred.token, { tool: 'read_file', arguments: { path: 'docs/race.md' } }, { capabilityToken: capSql.token })),
  );
  const raceAllowed = raceResults.filter(r => r.status === 'executed').length;
  const raceReplayBlocked = raceResults.filter(r => r.status === 'blocked' && r.code === 'CREDENTIAL_REPLAY').length;

  sdkSql.close();
  rmSync(dir, { recursive: true, force: true });

  const sqlP50 = percentile(sqlWarmLats, 0.5);
  const memP50 = percentile(memWarmLats, 0.5);
  const report = {
    generatedAt: new Date().toISOString(),
    policyDecisionLatencyMs: {
      samples: fwLats.length,
      p50: percentile(fwLats, 0.5),
      p95: percentile(fwLats, 0.95),
      p99: percentile(fwLats, 0.99),
    },
    inMemoryRuntimeEnforcementMs: {
      samples: memWarmLats.length,
      p50: memP50,
      p95: percentile(memWarmLats, 0.95),
      p99: percentile(memWarmLats, 0.99),
    },
    sqliteWalRuntimeEnforcementMs: {
      samples: sqlWarmLats.length,
      p50: sqlP50,
      p95: percentile(sqlWarmLats, 0.95),
      p99: percentile(sqlWarmLats, 0.99),
    },
    persistentStateOverheadMs: {
      p50Delta: +(sqlP50 - memP50).toFixed(3),
      p95Delta: +(percentile(sqlWarmLats, 0.95) - percentile(memWarmLats, 0.95)).toFixed(3),
    },
    endToEndFourStepWorkflowMs: {
      workflows: e2eLats.length,
      p50: percentile(e2eLats, 0.5),
      p95: percentile(e2eLats, 0.95),
    },
    concurrentWorkload16: {
      totalWallMs: concTotalMs,
      throughputCallsPerSec: +(16 / (concTotalMs / 1000)).toFixed(1),
      executed: concExecuted,
      replayRaceAllowed: raceAllowed,
      replayRaceBlocked: raceReplayBlocked,
    },
  };

  mkdirSync('docs/benchmark', { recursive: true });
  writeFileSync('docs/benchmark/latency-profile.json', JSON.stringify(report, null, 2));
  console.log(JSON.stringify(report, null, 2));
}

main().catch(err => {
  console.error(err);
  process.exitCode = 1;
});
