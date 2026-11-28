import { performance } from 'node:perf_hooks';
import { generateKeyPair } from 'jose';
import { IdentityShield, TaskCredentialIssuer } from '../src/security/identity-shield.ts';
import { McpSentinel } from '../src/security/mcp-sentinel.ts';
import { MemoryGuard } from '../src/security/memory-guard.ts';
import { dockerRunArgs } from '../src/security/sandbox.ts';

const percentile = (values: number[], p: number) => values.sort((a, b) => a - b)[Math.min(values.length - 1, Math.ceil(values.length * p) - 1)];
const timed = async (count: number, fn: (index: number) => void | Promise<void>) => {
  const samples: number[] = [];
  for (let i = 0; i < count; i++) { const start = performance.now(); await fn(i); samples.push(performance.now() - start); }
  return { samples: count, p50Ms: +percentile(samples, 0.5).toFixed(3), p95Ms: +percentile(samples, 0.95).toFixed(3),
    p99Ms: +percentile(samples, 0.99).toFixed(3), maxMs: +Math.max(...samples).toFixed(3) };
};

const keys = await generateKeyPair('EdDSA');
const issuer = new TaskCredentialIssuer({ issuer: 'https://identity.agentproof.test', kid: 'benchmark-key', privateKey: keys.privateKey, maxTtlSeconds: 60 });
const identity = await timed(250, async i => {
  const shield = new IdentityShield();
  shield.trustIssuer({ issuer: issuer.issuer, kid: issuer.kid, publicKey: keys.publicKey, maxTtlSeconds: 60 });
  const credential = await issuer.issue({ subject: 'benchmark-agent', audience: 'runtime', taskId: `task-${i}`, scopes: ['tool:read'], ttlSeconds: 30 });
  const result = await shield.verifyAndConsume(credential.token, { issuer: issuer.issuer, audience: 'runtime', taskId: `task-${i}`, requiredScopes: ['tool:read'] });
  if (!result.ok) throw new Error(result.code);
});

const server = { id: 'benchmark', transport: 'stdio' as const, endpoint: '/usr/bin/benchmark-mcp' };
const tools = [{ name: 'read_data', inputSchema: { type: 'object', properties: { id: { type: 'string' } } } }];
const sentinel = new McpSentinel(); sentinel.approve(server, tools, 'operator');
const mcp = await timed(5_000, () => { if (!sentinel.authorizeToolCall(server, tools, 'read_data').allowed) throw new Error('quarantined'); });

let memoryId = 0;
const memoryGuard = new MemoryGuard({ policies: [{ id: 'benchmark', tenant: 'tenant', session: 'session', namespaces: ['notes'],
  readers: ['agent'], writers: ['agent'], promoters: ['operator'], trustedSources: ['user'], maxEntryBytes: 1024 }], ids: () => `entry-${++memoryId}` });
const memoryContext = { policyId: 'benchmark', tenant: 'tenant', session: 'session', principal: 'agent' };
const memory = await timed(1_000, i => { memoryGuard.write({ namespace: 'notes', content: `synthetic-${i}`, source: 'user', sourceId: `turn-${i}` }, memoryContext); });

const image = 'registry.example.test/runner@sha256:' + 'a'.repeat(64);
const sandboxPolicy = await timed(5_000, i => { dockerRunArgs(image, `agentproof-00000000-0000-0000-0000-${String(i).padStart(12, '0')}`, ['/bin/true']); });

console.log(JSON.stringify({ generatedAt: new Date().toISOString(), synthetic: true,
  identityIssueAndVerify: identity, mcpPinnedSnapshotVerify: mcp, memoryPolicyWrite: memory, sandboxPolicyConstruction: sandboxPolicy,
  sandboxIsolationExecution: 'not measured by this microbenchmark; use npm run test:sandbox:docker on a Docker host' }, null, 2));
