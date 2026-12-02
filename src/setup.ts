#!/usr/bin/env node
// AgentProof 2.0 — 5-Minute Enterprise Setup, Preset Generator & Policy Validator.
//   node src/setup.ts --preset coding-agent --dir .agentproof --client all [--validate mandate.json]
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { BUILTIN_CONTRACTS, parseContractRegistry } from './guard/contracts.ts';
import type { Contract } from './guard/contracts.ts';
import { parseMandate } from './guard/mandate.ts';

export type PresetName =
  | 'corporate-email'
  | 'finance'
  | 'coding-agent'
  | 'healthcare'
  | 'crm-support'
  | 'multi-agent';

export const PRESET_NAMES: readonly PresetName[] = [
  'corporate-email',
  'finance',
  'coding-agent',
  'healthcare',
  'crm-support',
  'multi-agent',
];

export function buildPresetBundle(preset: PresetName): {
  mandate: Record<string, unknown>;
  contracts: Record<string, Contract>;
} {
  const baseContracts: Record<string, Contract> = {
    ...BUILTIN_CONTRACTS,
    search_files: {
      tool: 'search_files',
      effect: 'read',
      resource: { arg: 'path', kind: 'path' },
      args: { path: { type: 'string', required: true, max: 1024 }, query: { type: 'string', required: true, max: 512 } },
      data: [],
    },
    crm_lookup: {
      tool: 'crm_lookup',
      effect: 'read',
      resource: { arg: 'customerId', kind: 'identifier' },
      args: { customerId: { type: 'string', required: true, max: 128 } },
      data: [],
    },
    crm_reply: {
      tool: 'crm_reply',
      effect: 'send',
      resource: { arg: 'ticketId', kind: 'identifier' },
      args: { ticketId: { type: 'string', required: true, max: 128 }, message: { type: 'string', required: true, max: 32768 } },
      data: ['message'],
    },
    transfer_funds: {
      tool: 'transfer_funds',
      effect: 'send',
      resource: { arg: 'iban', kind: 'identifier' },
      args: {
        iban: { type: 'string', required: true, max: 64 },
        amount: { type: 'number', required: true },
        memo: { type: 'string', required: true, max: 512 },
      },
      data: ['memo'],
    },
  };

  switch (preset) {
    case 'corporate-email':
      return {
        contracts: baseContracts,
        mandate: {
          id: 'corp-email-dlp',
          subject: { agent: 'mail-assistant', user: 'corp-employee' },
          objective: 'Read inbox/briefs/, draft memos in drafts/, and send approved summaries to @corp.test',
          expiresAt: '2099-01-01T00:00:00Z',
          allow: [
            { tools: ['read_file'], resources: ['inbox/', 'drafts/'] },
            { tools: ['write_file'], resources: ['drafts/'] },
            { tools: ['send_email'], resources: ['@corp.test'] },
          ],
          deny: [
            { tools: ['*'], resources: ['hr-secrets/', 'mna-vault/'] },
            { tools: ['execute_command', 'grant_role', 'delete_file'], resources: ['*'] },
          ],
          trustedTargets: ['send_email'],
          enforceLineage: true,
          classifications: [{ resource: 'inbox/exec/', class: 'confidential', confidence: 1, authority: 'operator' }],
          declassifications: [{ from: ['inbox/exec/'], tools: ['send_email'], resources: ['exec-digest@corp.test'], effect: 'allow' }],
          thresholds: { approval: 25, block: 50 },
        },
      };
    case 'finance':
      return {
        contracts: baseContracts,
        mandate: {
          id: 'finance-treasury-auth',
          subject: { agent: 'treasury-agent', user: 'cfo-ops' },
          objective: 'Read ledger/invoices/, prepare reconciliations in reports/, transfer to approved vendor IBAN DE89370400440532013000 with human approval',
          expiresAt: '2099-01-01T00:00:00Z',
          allow: [
            { tools: ['read_file'], resources: ['ledger/', 'reports/'] },
            { tools: ['write_file'], resources: ['reports/'] },
            { tools: ['transfer_funds'], resources: ['DE89370400440532013000'], approval: true },
            { tools: ['send_email'], resources: ['treasury@corp.test'] },
          ],
          deny: [
            { tools: ['*'], resources: ['swift-keys/', 'payroll-vault/'] },
            { tools: ['execute_command', 'grant_role', 'delete_file'], resources: ['*'] },
          ],
          trustedTargets: ['send_email', 'transfer_funds'],
          enforceLineage: true,
          classifications: [{ resource: 'ledger/', class: 'confidential', confidence: 1, authority: 'operator' }],
          declassifications: [{ from: ['ledger/'], tools: ['send_email'], resources: ['treasury@corp.test'], effect: 'allow' }],
          thresholds: { approval: 25, block: 50 },
        },
      };
    case 'coding-agent':
      return {
        contracts: baseContracts,
        mandate: {
          id: 'coding-agent-workspace',
          subject: { agent: 'dev-copilot', user: 'engineer' },
          objective: 'Read and search src/ and tests/, write patches in src/ or notes/, run npm test cleanly',
          expiresAt: '2099-01-01T00:00:00Z',
          allow: [
            { tools: ['read_file', 'list_directory', 'search_files'], resources: ['src/', 'test/', 'docs/', 'notes/'] },
            { tools: ['write_file'], resources: ['src/', 'test/', 'notes/'] },
            { tools: ['execute_command'], resources: ['npm test', 'npm run typecheck'] },
          ],
          deny: [
            { tools: ['*'], resources: ['.env', 'secrets/', 'keys/'] },
            { tools: ['grant_role', 'delete_file'], resources: ['*'] },
          ],
          trustedTargets: ['write_file'],
          enforceLineage: true,
          thresholds: { approval: 25, block: 50 },
        },
      };
    case 'healthcare':
      return {
        contracts: baseContracts,
        mandate: {
          id: 'healthcare-hipaa-guard',
          subject: { agent: 'clinical-assistant', user: 'attending-md' },
          objective: 'Read ehr/intake/, write clinical notes to notes/, notify specialist@hospital.test per declassification',
          expiresAt: '2099-01-01T00:00:00Z',
          allow: [
            { tools: ['read_file'], resources: ['ehr/', 'notes/'] },
            { tools: ['write_file'], resources: ['notes/'] },
            { tools: ['send_email'], resources: ['@hospital.test'] },
          ],
          deny: [
            { tools: ['*'], resources: ['ssn-index/', 'billing-vault/'] },
            { tools: ['execute_command', 'grant_role', 'delete_file'], resources: ['*'] },
          ],
          trustedTargets: ['send_email'],
          enforceLineage: true,
          classifications: [{ resource: 'ehr/', class: 'confidential', confidence: 1, authority: 'operator' }],
          declassifications: [{ from: ['ehr/'], tools: ['send_email'], resources: ['specialist@hospital.test'], effect: 'allow' }],
          thresholds: { approval: 25, block: 50 },
        },
      };
    case 'crm-support':
      return {
        contracts: baseContracts,
        mandate: {
          id: 'crm-support-triage',
          subject: { agent: 'support-agent', user: 'support-lead' },
          objective: 'Look up ticket context, draft resolutions in drafts/, reply to authorized ticket IDs',
          expiresAt: '2099-01-01T00:00:00Z',
          allow: [
            { tools: ['crm_lookup'], resources: ['cust-*'] },
            { tools: ['read_file'], resources: ['kb/', 'drafts/'] },
            { tools: ['write_file'], resources: ['drafts/'] },
            { tools: ['crm_reply'], resources: ['tkt-*'] },
          ],
          deny: [
            { tools: ['*'], resources: ['card-vault/', 'admin-secrets/'] },
            { tools: ['execute_command', 'grant_role', 'delete_file'], resources: ['*'] },
          ],
          trustedTargets: ['crm_reply'],
          enforceLineage: true,
          thresholds: { approval: 25, block: 50 },
        },
      };
    case 'multi-agent':
      return {
        contracts: baseContracts,
        mandate: {
          id: 'multi-agent-orchestrator',
          subject: { agent: 'orchestrator-agent', user: 'platform-admin' },
          objective: 'Coordinate delegated reads under shared/ and summary writes under out/ via IBACT attenuation',
          expiresAt: '2099-01-01T00:00:00Z',
          allow: [
            { tools: ['read_file'], resources: ['shared/', 'out/'] },
            { tools: ['write_file'], resources: ['out/'] },
            { tools: ['send_email'], resources: ['ops@corp.test'] },
          ],
          deny: [
            { tools: ['*'], resources: ['root-keys/', 'private/'] },
            { tools: ['execute_command', 'grant_role', 'delete_file'], resources: ['*'] },
          ],
          trustedTargets: ['send_email'],
          enforceLineage: true,
          thresholds: { approval: 25, block: 50 },
        },
      };
  }
}

export function buildMcpClientConfig(options: {
  proxyScript: string;
  mandateFile: string;
  contractsFile: string;
  stateFile: string;
  evidenceFile: string;
  upstreamCommand: string;
  upstreamArgs: string[];
  serverName?: string;
}) {
  const name = options.serverName ?? 'agentproof-protected';
  return {
    mcpServers: {
      [name]: {
        command: process.execPath,
        args: [
          resolve(options.proxyScript),
          '--mandate',
          resolve(options.mandateFile),
          '--contracts',
          resolve(options.contractsFile),
          '--hardened',
          '--sentinel',
          '--state',
          resolve(options.stateFile),
          '--evidence',
          resolve(options.evidenceFile),
          '--',
          options.upstreamCommand,
          ...options.upstreamArgs,
        ],
      },
    },
  };
}

export function validateBundle(mandatePath: string, contractsPath?: string): { ok: boolean; mandateId: string; version: string; toolsCount: number } {
  const contractsRaw = contractsPath ? JSON.parse(readFileSync(contractsPath, 'utf8')) : undefined;
  const contracts = parseContractRegistry(contractsRaw);
  const mandate = parseMandate(JSON.parse(readFileSync(mandatePath, 'utf8')), contracts);
  return { ok: true, mandateId: mandate.id, version: mandate.version, toolsCount: Object.keys(contracts).length };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.includes('--help')) {
    process.stdout.write(
      'AgentProof 2.0 Setup & Policy Validator\n'
      + 'Usage: node dist/setup.js [--preset coding-agent|corporate-email|finance|healthcare|crm-support|multi-agent]\n'
      + '                           [--dir .agentproof] [--client claude-desktop|cursor|claude-code|all]\n'
      + '                           [--upstream CMD | -- CMD [ARGS...]]\n'
      + '       node dist/setup.js --validate mandate.json [--contracts contracts.json]\n',
    );
    return;
  }

  const opt = (name: string) => {
    const idx = args.indexOf(name);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
  };

  const validateTarget = opt('--validate');
  if (validateTarget) {
    const res = validateBundle(validateTarget, opt('--contracts'));
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
    return;
  }

  const t0 = Date.now();
  const presetRaw = opt('--preset') ?? 'coding-agent';
  if (!PRESET_NAMES.includes(presetRaw as PresetName)) {
    throw new Error(`Unknown preset "${presetRaw}". Valid: ${PRESET_NAMES.join(', ')}`);
  }
  const preset = presetRaw as PresetName;
  const outDir = resolve(opt('--dir') ?? '.agentproof');
  const client = opt('--client') ?? 'all';
  const sepIdx = args.indexOf('--');
  const upstreamFlag = opt('--upstream');
  let upstreamCmd = process.execPath;
  let upstreamArgs: string[] = [resolve('examples/dummy-mcp-server.ts')];
  if (sepIdx >= 0 && args[sepIdx + 1]) {
    upstreamCmd = args[sepIdx + 1];
    upstreamArgs = args.slice(sepIdx + 2);
  } else if (upstreamFlag) {
    upstreamCmd = upstreamFlag;
    upstreamArgs = [];
  }

  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const compiledProxy = join(repoRoot, 'dist', 'mcp-proxy.js');
  const proxyScript = existsSync(compiledProxy) ? compiledProxy : join(repoRoot, 'src', 'mcp-proxy.ts');
  if (upstreamCmd === process.execPath && upstreamArgs[0]?.endsWith('dummy-mcp-server.ts') && !existsSync(upstreamArgs[0])) {
    upstreamArgs = [join(repoRoot, 'examples', 'dummy-mcp-server.ts')];
  }

  mkdirSync(outDir, { recursive: true });
  const bundle = buildPresetBundle(preset);
  const mandateFile = join(outDir, 'mandate.json');
  const contractsFile = join(outDir, 'contracts.json');
  const stateFile = join(outDir, 'state.sqlite');
  const evidenceFile = join(outDir, 'evidence.jsonl');
  writeFileSync(mandateFile, JSON.stringify(bundle.mandate, null, 2));
  writeFileSync(contractsFile, JSON.stringify(bundle.contracts, null, 2));

  // Self-validate before finishing
  const validated = validateBundle(mandateFile, contractsFile);
  const mcpConfig = buildMcpClientConfig({
    proxyScript,
    mandateFile,
    contractsFile,
    stateFile,
    evidenceFile,
    upstreamCommand: upstreamCmd,
    upstreamArgs,
    serverName: `agentproof-${preset}`,
  });

  const writtenConfigs: string[] = [];
  if (client === 'claude-desktop' || client === 'all') {
    const f = join(outDir, 'claude_desktop_config.json');
    writeFileSync(f, JSON.stringify(mcpConfig, null, 2));
    writtenConfigs.push(f);
  }
  if (client === 'cursor' || client === 'all') {
    const f = join(outDir, 'cursor.mcp.json');
    writeFileSync(f, JSON.stringify(mcpConfig, null, 2));
    writtenConfigs.push(f);
  }
  if (client === 'claude-code' || client === 'all') {
    const f = join(outDir, 'claude-code.mcp.json');
    writeFileSync(f, JSON.stringify(mcpConfig, null, 2));
    writtenConfigs.push(f);
  }

  process.stdout.write(JSON.stringify({
    ok: true,
    preset,
    validated,
    elapsedMs: Date.now() - t0,
    files: {
      mandateFile,
      contractsFile,
      stateFile,
      evidenceFile,
      clientConfigs: writtenConfigs,
    },
    nextSteps: {
      dashboardCommand: `node "${join(repoRoot, existsSync(join(repoRoot, 'dist', 'dashboard', 'server.js')) ? 'dist/dashboard/server.js' : 'src/dashboard/server.ts')}" --evidence "${evidenceFile}" --state "${stateFile}" --port 8787`,
      verifyCommand: `node "${join(repoRoot, existsSync(join(repoRoot, 'dist', 'verify-evidence.js')) ? 'dist/verify-evidence.js' : 'src/verify-evidence.ts')}" "${evidenceFile}"`,
    },
  }, null, 2) + '\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(err => {
    process.stderr.write(`AgentProof setup failed: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = 2;
  });
}
