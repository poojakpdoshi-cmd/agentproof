#!/usr/bin/env node
// Interactive AgentProof 2.0 Security Control Plane & Evidence Dashboard.
//   node src/dashboard/server.ts --evidence FILE [--state FILE.sqlite] [--port 8787] [--mode LABEL]
//   node src/dashboard/server.ts --evidence FILE --export OUT.html [--mode LABEL]
import { createPublicKey } from 'node:crypto';
import type { KeyObject } from 'node:crypto';
import { createServer } from 'node:http';
import type { Server } from 'node:http';
import { readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseJsonl, verifyLedger } from '../guard/ledger.ts';
import type { Anchor, Entry } from '../guard/ledger.ts';
import { DashboardControlPlane } from './control-plane.ts';
import { summarize } from './summary.ts';

const html = readFileSync(new URL('./index.html', import.meta.url), 'utf8');
const app = readFileSync(new URL('./app.js', import.meta.url), 'utf8');
export const css = readFileSync(new URL('./style.css', import.meta.url), 'utf8');

const SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
  'Content-Security-Policy':
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
};

async function readJsonBody(req: import('node:http').IncomingMessage): Promise<Record<string, unknown>> {
  let raw = '';
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 32_768) throw new Error('PAYLOAD_TOO_LARGE');
  }
  const parsed: unknown = raw.trim() ? JSON.parse(raw) : {};
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('INVALID_JSON_OBJECT');
  return parsed as Record<string, unknown>;
}

export function startDashboardServer(options: {
  evidenceFile: string;
  stateFile?: string;
  port?: number;
  mode?: string;
  ledgerKey?: Buffer;
  ed25519PublicKey?: KeyObject;
  anchor?: Anchor;
  operatorToken?: string;
  auditorToken?: string;
  viewerToken?: string;
  benchmarkDir?: string;
}): Promise<{ server: Server; port: number; url: string; operatorToken: string; auditorToken: string; viewerToken: string; control: DashboardControlPlane; close: () => Promise<void> }> {
  const requestedPort = options.port ?? 8787;
  const control = new DashboardControlPlane({
    evidenceFile: options.evidenceFile,
    stateFile: options.stateFile,
    modeLabel: (options.mode ?? 'LIVE CONTROL PLANE').slice(0, 80),
    ledgerKey: options.ledgerKey,
    operatorToken: options.operatorToken,
    auditorToken: options.auditorToken,
    viewerToken: options.viewerToken,
    benchmarkDir: options.benchmarkDir,
  });

  let boundPort = requestedPort;
  const server = createServer(async (req, res) => {
    const allowedHosts = new Set([`127.0.0.1:${boundPort}`, `localhost:${boundPort}`]);
    const host = req.headers.host ?? '';
    if (!allowedHosts.has(host)) {
      res.writeHead(421, SECURITY_HEADERS).end();
      return;
    }

    const origin = req.headers.origin;
    if (origin && origin !== `http://127.0.0.1:${boundPort}` && origin !== `http://localhost:${boundPort}`) {
      res.writeHead(403, { ...SECURITY_HEADERS, 'Content-Type': 'application/json' }).end(JSON.stringify({ error: 'origin rejected' }));
      return;
    }

    const method = req.method ?? 'GET';
    const path = (req.url ?? '/').split('?')[0];
    const sendJson = (code: number, body: unknown) =>
      res.writeHead(code, { ...SECURITY_HEADERS, 'Content-Type': 'application/json' }).end(JSON.stringify(body));

    try {
      if (method === 'GET') {
        if (path === '/') return res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8' }).end(html);
        if (path === '/style.css') return res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/css; charset=utf-8' }).end(css);
        if (path === '/app.js') return res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/javascript; charset=utf-8' }).end(app);
        if (path === '/api/state') {
          const parsed = parseJsonl(readFileSync(options.evidenceFile, 'utf8'));
          const verification = verifyLedger(parsed.values, { key: options.ledgerKey, ed25519PublicKey: options.ed25519PublicKey, anchor: options.anchor });
          if (parsed.errors.length) { verification.ok = false; verification.issues.unshift(...parsed.errors); }
          const entries = parsed.values.filter((v): v is Entry => v !== null && typeof v === 'object') as Entry[];
          return sendJson(200, summarize(entries, verification, { file: options.evidenceFile.split(/[\\/]/).pop()!, mode: (options.mode ?? 'LIVE CONTROL PLANE').slice(0, 80) }));
        }
        if (path === '/healthz') {
          const h = control.healthStatus(options.ed25519PublicKey);
          return sendJson(h.ok ? 200 : 503, h);
        }
        if (path === '/metrics') {
          return res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' })
            .end(control.prometheusMetrics(options.ed25519PublicKey));
        }
        if (path === '/api/benchmarks/summary') return sendJson(200, control.benchmarkSummaries());
        if (path === '/api/control/posture') {
          const role = control.resolveRole(req.headers.authorization);
          if (!role) return sendJson(401, { error: 'Bearer token required' });
          return sendJson(200, { role, ...control.securityPosture() });
        }
        if (path === '/api/audit/export') {
          const role = control.resolveRole(req.headers.authorization);
          if (!role) return sendJson(401, { error: 'Bearer token required' });
          if (role !== 'auditor' && role !== 'operator') return sendJson(403, { error: 'Auditor or operator role required' });
          const exp = control.exportAuditNdjson(options.ed25519PublicKey);
          return res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': 'application/x-ndjson; charset=utf-8',
            'X-AgentProof-Ledger-Ok': String(exp.ok),
            'X-AgentProof-Ledger-Head': exp.head ? `${exp.head.seq}:${exp.head.hash}` : 'empty',
          }).end(exp.ndjson);
        }
        return res.writeHead(404, SECURITY_HEADERS).end();
      }

      if (method === 'POST') {
        const role = control.resolveRole(req.headers.authorization);
        if (!role) {
          return sendJson(401, { error: 'Bearer operator token required' });
        }
        if (role !== 'operator') {
          return sendJson(403, { error: `Operator role required (current role: ${role})` });
        }
        const body = await readJsonBody(req);
        if (path === '/api/approvals/decide') {
          const result = control.decideApproval({
            actionId: String(body.actionId ?? ''),
            approver: String(body.approver ?? ''),
            approved: body.approved === true,
          });
          return sendJson(result.ok ? 200 : result.status, result);
        }
        if (path === '/api/memory/promote') {
          try {
            const promoted = control.promoteMemory({
              id: String(body.id ?? ''),
              expectedVersion: Number(body.expectedVersion ?? 1),
              reason: String(body.reason ?? ''),
              promoter: String(body.promoter ?? ''),
              overrideRisk: body.overrideRisk === true,
            });
            return sendJson(200, { ok: true, entry: promoted });
          } catch (err) {
            return sendJson(409, { ok: false, code: err instanceof Error ? err.message : 'PROMOTE_FAILED' });
          }
        }
        if (path === '/api/memory/rollback') {
          try {
            const rolled = control.rollbackMemory({
              id: String(body.id ?? ''),
              targetVersion: Number(body.targetVersion ?? 1),
              reason: String(body.reason ?? ''),
              promoter: String(body.promoter ?? ''),
            });
            return sendJson(200, { ok: true, entry: rolled });
          } catch (err) {
            return sendJson(409, { ok: false, code: err instanceof Error ? err.message : 'ROLLBACK_FAILED' });
          }
        }
        if (path === '/api/memory/batch-triage') {
          try {
            const items = Array.isArray(body.items) ? body.items : [];
            const batch = control.batchTriageMemory({
              action: body.action === 'rollback' ? 'rollback' : body.action === 'promote' ? 'promote' : ('invalid' as 'promote'),
              items: items.map(it => ({
                id: String((it as Record<string, unknown>)?.id ?? ''),
                expectedVersion: typeof (it as Record<string, unknown>)?.expectedVersion === 'number' ? Number((it as Record<string, unknown>).expectedVersion) : undefined,
                targetVersion: typeof (it as Record<string, unknown>)?.targetVersion === 'number' ? Number((it as Record<string, unknown>).targetVersion) : undefined,
              })),
              reason: String(body.reason ?? ''),
              promoter: String(body.promoter ?? ''),
            });
            return sendJson(batch.succeeded > 0 || batch.failed === 0 ? 200 : 409, batch);
          } catch (err) {
            return sendJson(400, { ok: false, code: err instanceof Error ? err.message : 'BATCH_TRIAGE_FAILED' });
          }
        }
        if (path === '/api/demo/run-comparison') {
          const scenario = body.scenario === 'exfil' ? 'exfil' : 'recovery';
          const out = await control.runComparison(scenario);
          return sendJson(200, out);
        }
        return res.writeHead(404, SECURITY_HEADERS).end();
      }

      res.writeHead(405, SECURITY_HEADERS).end();
    } catch {
      sendJson(500, { error: 'control-plane request failed' });
    }
  });

  return new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(requestedPort, '127.0.0.1', () => {
      const addr = server.address();
      if (addr && typeof addr === 'object') boundPort = addr.port;
      resolve({
        server,
        port: boundPort,
        url: `http://127.0.0.1:${boundPort}/`,
        operatorToken: control.operatorToken,
        auditorToken: control.auditorToken,
        viewerToken: control.viewerToken,
        control,
        async close() {
          control.close();
          await new Promise<void>(r => server.close(() => r()));
        },
      });
    });
  });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  const opt = (name: string) => args.includes(name) ? args[args.indexOf(name) + 1] : undefined;
  const evidence = opt('--evidence');
  if (!evidence || args.includes('--help')) {
    process.stdout.write('Usage: node src/dashboard/server.ts --evidence FILE [--state FILE.sqlite] [--port 8787] [--mode LABEL] [--pubkey KEY.pem] [--export OUT.html]\n');
    process.exit(evidence ? 0 : 2);
  }
  const mode = (opt('--mode') ?? 'LIVE EVIDENCE FILE').slice(0, 80);
  const keyHex = process.env.AGENTPROOF_EVIDENCE_KEY;
  const key = keyHex && /^[0-9a-f]{64}$/i.test(keyHex) ? Buffer.from(keyHex, 'hex') : undefined;
  const pubkeyPath = opt('--pubkey');
  const ed25519PublicKey: KeyObject | undefined = pubkeyPath ? createPublicKey(readFileSync(pubkeyPath, 'utf8')) : undefined;
  const anchorRaw = process.env.AGENTPROOF_ANCHOR?.match(/^(\d+):([0-9a-f]{64})$/);
  const anchor: Anchor | undefined = anchorRaw ? { seq: Number(anchorRaw[1]), hash: anchorRaw[2] } : undefined;
  const stateFile = opt('--state');
  const out = opt('--export');

  if (out) {
    const parsed = parseJsonl(readFileSync(evidence, 'utf8'));
    const verification = verifyLedger(parsed.values, { key, ed25519PublicKey, anchor });
    if (parsed.errors.length) { verification.ok = false; verification.issues.unshift(...parsed.errors); }
    const entries = parsed.values.filter((v): v is Entry => v !== null && typeof v === 'object') as Entry[];
    const snapshot = summarize(entries, verification, { file: evidence.split(/[\\/]/).pop()!, mode });
    const json = JSON.stringify(snapshot).replace(/</g, '\\u003c').replace(/[\u2028\u2029]/g, c => '\\u' + c.charCodeAt(0).toString(16));
    writeFileSync(out, html.replace('<link rel="stylesheet" href="style.css">', () => `<style>${css}</style>`).replace('<script src="app.js"></script>', () => `<script type="application/json" id="state">${json}</script>\n<script>${app}</script>`));
    process.stdout.write(`Wrote ${out}\n`);
  } else {
    const port = Number(opt('--port') ?? 8787);
    const srv = await startDashboardServer({ evidenceFile: evidence, stateFile, port, mode, ledgerKey: key, ed25519PublicKey, anchor });
    process.stdout.write(`AgentProof control plane: ${srv.url} (evidence: ${evidence})\n`);
    process.stdout.write(`Operator Bearer token: ${srv.operatorToken}\n`);
    process.stdout.write(`Quick-unlock loopback URL (token stays local in fragment): ${srv.url}#token=${srv.operatorToken}\n`);
  }
}
