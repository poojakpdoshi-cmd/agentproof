from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence


class AgentProofRpcError(RuntimeError):
    """Raised when the underlying AgentProof runtime bridge returns an RPC or configuration error."""


@dataclass(frozen=True)
class RecoveryDirective:
    blocked_tool: str
    reason: str
    remediation: str
    suggested_alternatives: tuple[str, ...]
    raw: Dict[str, Any]

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> Optional["RecoveryDirective"]:
        if not isinstance(data, dict):
            return None
        alts = (
            data.get("suggestedTargets")
            or data.get("suggestedAlternatives")
            or data.get("suggested_alternatives")
            or []
        )
        return cls(
            blocked_tool=str(data.get("blockedTool") or data.get("blocked_tool") or data.get("forbiddenTarget") or ""),
            reason=str(data.get("reason") or data.get("reasonCode") or ""),
            remediation=str(data.get("remediation") or data.get("guidance") or ""),
            suggested_alternatives=tuple(str(x) for x in alts) if isinstance(alts, list) else (),
            raw=dict(data),
        )


class AgentProofBlockedError(PermissionError):
    """Raised when AgentProof blocks a tool execution at identity, MCP, memory, capability, or firewall stage."""

    def __init__(
        self,
        stage: str,
        code: str,
        action_id: Optional[str] = None,
        directive: Optional[RecoveryDirective] = None,
    ) -> None:
        self.stage = stage
        self.code = code
        self.action_id = action_id
        self.directive = directive
        detail = f"AgentProof blocked action at {stage}: {code}"
        if directive and directive.remediation:
            detail += f" ({directive.remediation})"
        super().__init__(detail)


class AgentProofApprovalRequiredError(PermissionError):
    """Raised when AgentProof requires explicit human approval before executing an action."""

    def __init__(
        self,
        action_id: str,
        reasons: Sequence[str],
        directive: Optional[RecoveryDirective] = None,
    ) -> None:
        self.action_id = action_id
        self.reasons = tuple(reasons)
        self.directive = directive
        super().__init__(f"AgentProof approval required ({action_id}): {', '.join(self.reasons)}")


@dataclass(frozen=True)
class RuntimeAuthorization:
    action_id: str
    action: Dict[str, Any]
    repaired_from_digest: Optional[str] = None


def _resolve_bridge_path(bridge_path: Optional[str | os.PathLike[str]] = None) -> Path:
    if bridge_path is not None:
        explicit = Path(bridge_path)
        if explicit.is_file():
            return explicit
        raise FileNotFoundError(f"AgentProof bridge script not found at explicit path: {explicit}")
    candidates: List[Path] = []
    env_root = os.environ.get("AGENTPROOF_HOME")
    if env_root:
        candidates.append(Path(env_root) / "src" / "runtime-bridge.ts")
    candidates.append(Path.cwd() / "src" / "runtime-bridge.ts")
    candidates.append(Path(__file__).resolve().parents[3] / "src" / "runtime-bridge.ts")
    for cand in candidates:
        if cand.is_file():
            return cand
    raise FileNotFoundError(
        "Unable to locate src/runtime-bridge.ts. Pass bridge_path=... or set AGENTPROOF_HOME."
    )


class AgentProofClient:
    """Thread-safe Python client connected to the unified Node AgentProof 2.0 runtime bridge."""

    def __init__(
        self,
        *,
        state_file: Optional[str] = None,
        evidence_file: Optional[str] = None,
        bridge_path: Optional[str | os.PathLike[str]] = None,
        node_binary: Optional[str] = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        self._node = node_binary or shutil.which("node")
        if not self._node:
            raise RuntimeError("Node.js >= 24 is required on PATH to run AgentProof runtime bridge.")
        self._bridge = _resolve_bridge_path(bridge_path)
        self._timeout = timeout_seconds
        self._lock = threading.Lock()
        self._seq = 1
        self._closed = False

        cmd = [self._node, str(self._bridge)]
        if state_file:
            cmd.extend(["--state", state_file])
        if evidence_file:
            cmd.extend(["--evidence", evidence_file])

        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            cwd=str(self._bridge.parent.parent),
        )

    @classmethod
    def connect(
        cls,
        *,
        state_file: Optional[str] = None,
        evidence_file: Optional[str] = None,
        bridge_path: Optional[str | os.PathLike[str]] = None,
        tenant: Optional[str] = None,
        session: Optional[str] = None,
        agents: Optional[Sequence[str]] = None,
        promoters: Optional[Sequence[str]] = None,
        contracts: Optional[Dict[str, Any]] = None,
    ) -> "AgentProofClient":
        client = cls(state_file=state_file, evidence_file=evidence_file, bridge_path=bridge_path)
        init_params: Dict[str, Any] = {}
        if tenant:
            init_params["tenant"] = tenant
        if session:
            init_params["session"] = session
        if state_file:
            init_params["stateFile"] = state_file
        if evidence_file:
            init_params["evidenceFile"] = evidence_file
        if agents:
            init_params["agents"] = list(agents)
        if promoters:
            init_params["promoters"] = list(promoters)
        if contracts:
            init_params["contracts"] = contracts
        client.call("init", init_params)
        return client

    def __enter__(self) -> "AgentProofClient":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def call(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        with self._lock:
            if self._closed or self._proc.poll() is not None:
                raise AgentProofRpcError("AgentProof bridge process is closed.")
            assert self._proc.stdin is not None and self._proc.stdout is not None
            req_id = self._seq
            self._seq += 1
            payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}}
            self._proc.stdin.write(json.dumps(payload) + "\n")
            self._proc.stdin.flush()

            line = self._proc.stdout.readline()
            if not line:
                err = self._proc.stderr.read() if self._proc.stderr else ""
                raise AgentProofRpcError(f"AgentProof bridge closed unexpectedly on {method}: {err}")
            resp = json.loads(line)
            if "error" in resp and resp["error"]:
                err_obj = resp["error"]
                raise AgentProofRpcError(str(err_obj.get("message") or err_obj))
            return resp.get("result") or {}

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            try:
                if self._proc.poll() is None and self._proc.stdin:
                    self._proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self._seq, "method": "shutdown", "params": {}}) + "\n")
                    self._proc.stdin.flush()
                    self._proc.wait(timeout=3.0)
            except Exception:
                self._proc.kill()
            finally:
                if self._proc.poll() is None:
                    self._proc.kill()
                    self._proc.wait(timeout=2.0)
                for pipe in (self._proc.stdin, self._proc.stdout, self._proc.stderr):
                    if pipe is not None:
                        try:
                            pipe.close()
                        except Exception:
                            pass

    def issue_root_capability(
        self,
        *,
        agent: str,
        task_id: str,
        objective: str,
        caveats: Dict[str, Any],
        root_subject: str = "operator",
    ) -> Dict[str, Any]:
        return self.call(
            "issue_root_capability",
            {
                "rootSubject": root_subject,
                "agent": agent,
                "taskId": task_id,
                "objective": objective,
                "caveats": caveats,
            },
        )

    def revoke_capability_block(self, block_id: str) -> None:
        self.call("revoke_capability_block", {"blockId": block_id})

    def revoke_agent(self, agent: str) -> None:
        self.call("revoke_agent", {"agent": agent})

    def issue_step_credential(
        self,
        *,
        subject: str,
        task_id: str,
        scopes: Sequence[str],
        ttl_seconds: int = 120,
    ) -> Dict[str, Any]:
        return self.call(
            "issue_step_credential",
            {
                "subject": subject,
                "taskId": task_id,
                "scopes": list(scopes),
                "ttlSeconds": ttl_seconds,
            },
        )

    def approve_mcp_server(
        self,
        *,
        server: Dict[str, Any],
        tools: Sequence[Dict[str, Any]],
        approved_by: str = "python-operator",
    ) -> Dict[str, Any]:
        return self.call(
            "approve_mcp_server",
            {"server": server, "tools": list(tools), "approvedBy": approved_by},
        )

    def verify_mcp_tools(
        self,
        *,
        server: Dict[str, Any],
        tools: Sequence[Dict[str, Any]],
        tool_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"server": server, "tools": list(tools)}
        if tool_name:
            params["toolName"] = tool_name
        return self.call("verify_mcp_tools", params)

    def write_memory(
        self,
        *,
        content: str,
        source: str,
        source_id: str,
        namespace: str = "notes",
        principal: str = "host-operator",
        policy_id: str = "default-memory",
    ) -> Dict[str, Any]:
        return self.call(
            "write_memory",
            {
                "namespace": namespace,
                "content": content,
                "source": source,
                "sourceId": source_id,
                "principal": principal,
                "policyId": policy_id,
            },
        )

    def promote_memory(
        self,
        *,
        entry_id: str,
        expected_version: int,
        reason: str,
        principal: str = "security-operator",
        override_risk: bool = False,
    ) -> Dict[str, Any]:
        return self.call(
            "promote_memory",
            {
                "id": entry_id,
                "expectedVersion": expected_version,
                "reason": reason,
                "principal": principal,
                "overrideRisk": override_risk,
            },
        )

    def quarantined_memory(self, *, namespace: str = "notes", principal: str = "security-operator") -> List[Dict[str, Any]]:
        res = self.call("quarantined_memory", {"namespace": namespace, "principal": principal})
        return res if isinstance(res, list) else []

    def create_runtime(
        self,
        *,
        mandate: Dict[str, Any],
        task_id: str,
        server: Optional[Dict[str, Any]] = None,
        tools: Optional[Sequence[Dict[str, Any]]] = None,
        auto_repair_secrets: bool = True,
        persist_tool_outputs: bool = False,
    ) -> str:
        params: Dict[str, Any] = {
            "mandate": mandate,
            "taskId": task_id,
            "autoRepairSecrets": auto_repair_secrets,
            "persistToolOutputs": persist_tool_outputs,
        }
        if server:
            params["server"] = server
        if tools is not None:
            params["tools"] = list(tools)
        res = self.call("create_runtime", params)
        return str(res["runtimeId"])

    def authorize(
        self,
        *,
        runtime_id: str,
        tool: str,
        arguments: Dict[str, Any],
        credential: Optional[str] = None,
        capability_token: Optional[str] = None,
        context: Optional[Sequence[Dict[str, Any]]] = None,
        subject: Optional[str] = None,
        skip_identity: bool = False,
    ) -> RuntimeAuthorization:
        res = self.call(
            "authorize",
            {
                "runtimeId": runtime_id,
                "credential": credential,
                "capabilityToken": capability_token,
                "action": {"tool": tool, "arguments": arguments},
                "context": list(context) if context else [],
                "skipIdentity": skip_identity,
                **({"subject": subject} if subject else {}),
            },
        )
        status = res.get("status")
        directive = RecoveryDirective.from_dict(res.get("directive"))
        if status == "blocked":
            raise AgentProofBlockedError(
                stage=str(res.get("stage") or "unknown"),
                code=str(res.get("code") or "BLOCKED"),
                action_id=res.get("actionId"),
                directive=directive,
            )
        if status == "approval":
            raise AgentProofApprovalRequiredError(
                action_id=str(res.get("actionId") or ""),
                reasons=res.get("reasons") or ["APPROVAL_REQUIRED"],
                directive=directive,
            )
        return RuntimeAuthorization(
            action_id=str(res["actionId"]),
            action=dict(res["action"]),
            repaired_from_digest=res.get("repairedFromDigest"),
        )

    def complete_output(
        self,
        *,
        runtime_id: str,
        action_id: str,
        action: Dict[str, Any],
        output: Any,
    ) -> Any:
        res = self.call(
            "complete_output",
            {
                "runtimeId": runtime_id,
                "actionId": action_id,
                "action": action,
                "output": output,
            },
        )
        return res.get("output")

    def verify_ledger(self) -> Dict[str, Any]:
        return self.call("verify_ledger", {})
