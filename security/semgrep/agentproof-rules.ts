// Semgrep rule self-test fixture for agentproof-rules.yml (`semgrep --test security/semgrep/`).
// Not compiled or executed: each `ruleid:` line must be reported, each `ok:` line must not.
import { exec, execFile, spawn } from 'node:child_process';
import * as cp from 'node:child_process';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import vm from 'node:vm';

declare const userInput: string;
declare const tool: { arguments: { path: string } };
declare function escapeRe(value: string): string;
declare function safeEqual(a: string, b: string): boolean;

// ruleid: agentproof.child-process-shell
exec(`cat ${tool.arguments.path}`);
// ruleid: agentproof.child-process-shell
cp.execSync('git log ' + userInput);
// ruleid: agentproof.child-process-shell
spawn('sh', ['-c', userInput], { stdio: 'inherit', shell: true });
// ok: agentproof.child-process-shell
spawn('git', ['log', '--', userInput], { stdio: 'inherit' });
// ok: agentproof.child-process-shell
execFile('git', ['status'], { shell: false });
// ok: agentproof.child-process-shell
/^a+$/.exec(userInput);

// ruleid: agentproof.dynamic-code-execution
eval(userInput);
// ruleid: agentproof.dynamic-code-execution
const fn = new Function('x', userInput);
// ruleid: agentproof.dynamic-code-execution
vm.runInNewContext(userInput, {});
// ok: agentproof.dynamic-code-execution
JSON.parse(userInput);

// ruleid: agentproof.insecure-randomness
const approvalNonce = Math.random().toString(36);
// ok: agentproof.insecure-randomness
const requestId = randomUUID();

// ruleid: agentproof.weak-hash
createHash('md5').update(userInput).digest('hex');
// ruleid: agentproof.weak-hash
createHmac('sha1', 'k').update(userInput).digest('hex');
// ok: agentproof.weak-hash
createHash('sha256').update(userInput).digest('hex');

declare const entry: { hash: string; mac: string };
declare const presented: string;
declare const expectedSignature: string;
declare let token: string | undefined;
declare const presentedDigest: string;
declare const options: { consumeToken?: boolean };
function verify(mac: string): boolean {
  // ruleid: agentproof.non-constant-time-secret-compare
  if (entry.mac === mac) return true;
  // ruleid: agentproof.non-constant-time-secret-compare
  if (presented !== expectedSignature) return false;
  // ok: agentproof.non-constant-time-secret-compare
  if (typeof token === 'string') return safeEqual(token, presented);
  // ok: agentproof.non-constant-time-secret-compare
  if (token === undefined) return false;
  // ok: agentproof.non-constant-time-secret-compare
  if (entry.hash !== presentedDigest) return false;
  // ok: agentproof.non-constant-time-secret-compare
  if (options.consumeToken !== false) return false;
  // ok: agentproof.non-constant-time-secret-compare
  return safeEqual(entry.mac, mac);
}

// ruleid: agentproof.tls-verification-disabled
const agentOptions = { keepAlive: true, rejectUnauthorized: false };
// ruleid: agentproof.tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';
// ok: agentproof.tls-verification-disabled
const strictOptions = { keepAlive: true, rejectUnauthorized: true };

const WORD = 'secret';
// ruleid: agentproof.regexp-from-unescaped-input
new RegExp(userInput);
// ruleid: agentproof.regexp-from-unescaped-input
new RegExp(`^${tool.arguments.path}/`, 'i');
// ok: agentproof.regexp-from-unescaped-input
new RegExp(`(?:^|\\W)${escapeRe(userInput)}(?:$|\\W)`);
// ok: agentproof.regexp-from-unescaped-input
new RegExp(`\\b${WORD}\\b`, 'i');
// ok: agentproof.regexp-from-unescaped-input
new RegExp(`(?:^|\\s)${escapeRe(userInput.toLowerCase())}(?:$|\\s)`);
// ok: agentproof.regexp-from-unescaped-input
new RegExp('^[a-z]+$', 'u');
// ok: agentproof.regexp-from-unescaped-input
new RegExp(WORD);

function isAllowed(raw: string): boolean {
  // ruleid: agentproof.fail-open-catch
  try {
    return JSON.parse(raw).allowed === true;
  } catch {
    return true;
  }
}
function decide(raw: string): { decision: string } {
  // ruleid: agentproof.fail-open-catch
  try { return JSON.parse(raw); } catch (error) { return { decision: 'ALLOW' }; }
}
function isAllowedClosed(raw: string): boolean {
  // ok: agentproof.fail-open-catch
  try { return JSON.parse(raw).allowed === true; } catch { return false; }
}

const server = createServer(() => {});
// ruleid: agentproof.listen-all-interfaces
server.listen(8080);
// ruleid: agentproof.listen-all-interfaces
server.listen(8080, '0.0.0.0');
// ok: agentproof.listen-all-interfaces
server.listen(8080, '127.0.0.1', () => {});
