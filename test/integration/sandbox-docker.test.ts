import assert from 'node:assert/strict';
import test from 'node:test';
import { DockerSandbox, SandboxError } from '../../src/security/sandbox.ts';
import { runSecurityJourney } from '../../demo/security-journey.ts';

const enabled = process.env.AGENTPROOF_RUN_DOCKER_TESTS === '1';
const image = process.env.AGENTPROOF_SANDBOX_IMAGE ?? '';

test('Docker backend provides observed filesystem, network, identity, secret and timeout boundaries', { skip: !enabled }, async () => {
  assert.match(image, /@sha256:[a-f0-9]{64}$/);
  const sandbox = new DockerSandbox({ image, limits: { timeoutMs: 2_000, memoryMiB: 64, cpus: 0.5, pids: 32, outputBytes: 65_536, tmpfsMiB: 8 } });
  assert.equal(await sandbox.probe(), true);
  const marker = 'HOST_ONLY_' + Math.random().toString(16).slice(2);
  process.env.AGENTPROOF_HOST_SECRET_MARKER = marker;
  const result = await sandbox.run({ argv: ['/bin/sh', '-c', [
    'test "$(id -u)" != 0',
    'test ! -w /',
    'test -w /tmp',
    'test ! -e /var/run/docker.sock',
    'test -z "$AGENTPROOF_HOST_SECRET_MARKER"',
    'test ! -e /sys/class/net/eth0',
    'printf isolated',
  ].join(' && ')] });
  assert.equal(result.stdout, 'isolated');
  const short = new DockerSandbox({ image, limits: { timeoutMs: 100, memoryMiB: 64, cpus: 0.5, pids: 32, outputBytes: 65_536, tmpfsMiB: 8 } });
  await assert.rejects(() => short.run({ argv: ['/bin/sh', '-c', 'sleep 5'] }),
    (error: unknown) => error instanceof SandboxError && error.code === 'SANDBOX_TIMEOUT');
});

test('full security journey executes its approved command inside Docker', { skip: !enabled }, async () => {
  const report = await runSecurityJourney(image);
  assert.equal(report.steps.at(-1)?.observed, 'executed');
  assert.equal(report.checks.reportToolCalls, 1);
  assert.equal(report.checks.quarantinedMemoryEntries, 1);
  assert.match(JSON.stringify(report.containerOutput), /isolated/);
});
