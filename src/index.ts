export { AgentProofSDK } from './sdk/agentproof.ts';
export type { ProtectedMcpClientOptions, WrappedToolHandler } from './sdk/agentproof.ts';

export { AgentProofRuntime } from './security/runtime.ts';
export type { RuntimeOutcome, RuntimePreAuthOutcome } from './security/runtime.ts';

export { IdentityShield, TaskCredentialIssuer } from './security/identity-shield.ts';
export type { IssuedTaskCredential, TaskCredentialRequest, VerifiedAgentIdentity } from './security/identity-shield.ts';

export { CapabilityIssuer, CapabilityShield, attenuateCapability } from './security/capability-shield.ts';
export type { CapabilityCaveats, CapabilityChain, CapabilityFailure, SensitivityLevel, VerifiedCapability } from './security/capability-shield.ts';

export { McpSentinel, scanToolDefinitions } from './security/mcp-sentinel.ts';
export type { McpServerIdentity, McpToolDefinition, SentinelDecision, ToolPoisoningFinding } from './security/mcp-sentinel.ts';

export { MemoryGuard } from './security/memory-guard.ts';
export type { MemoryContext, MemoryPolicy, MemorySourceKind, MemoryStatus, MemoryVersion } from './security/memory-guard.ts';

export { DockerSandbox, DockerSandboxExecutor, SandboxError } from './security/sandbox.ts';
export { PersistentStateStore } from './security/state-store.ts';

export { Firewall } from './guard/firewall.ts';
export type { DecisionKind, Executor, ToolAction, Verdict } from './guard/firewall.ts';
export { EvidenceLedger, verifyLedger } from './guard/ledger.ts';
export type { Anchor, Entry, VerifyResult } from './guard/ledger.ts';
export { BUILTIN_CONTRACTS, canonicalCommand, canonicalEmail, canonicalIdentifier, canonicalUrl, parseAction, parseContractRegistry } from './guard/contracts.ts';
export type { Contract, Effect, ParsedAction } from './guard/contracts.ts';
export { detectInjection, normalize } from './guard/injection.ts';
export { mcpGuard } from './guard/mcp-guard.ts';
export type { GuardDecision } from './guard/mcp-guard.ts';
export { repairOrAdviseRequest } from './guard/request-repair.ts';
export type { RecoveryDirective } from './guard/request-repair.ts';
