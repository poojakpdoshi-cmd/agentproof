from __future__ import annotations

import functools
import inspect
import json
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from .client import AgentProofApprovalRequiredError, AgentProofBlockedError, AgentProofClient


def guard_tool(
    fn: Callable[..., Any],
    *,
    client: AgentProofClient,
    runtime_id: str,
    tool_name: Optional[str] = None,
    credential_provider: Callable[[str], str],
    capability_token: Optional[str] = None,
    context_provider: Optional[Callable[[], Sequence[Dict[str, Any]]]] = None,
) -> Callable[..., Any]:
    """
    Wrap any Python tool callable with AgentProof 2.0 Identity, IBACT, MemoryGuard,
    MCP Sentinel, Hardened Firewall, Request Repair, Output Redaction & Audit Ledger enforcement.
    """
    resolved_name = tool_name or getattr(fn, "name", None) or getattr(fn, "__name__", "tool")
    sig = inspect.signature(fn)

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        bound = sig.bind_partial(*args, **kwargs)
        bound.apply_defaults()
        raw_arguments = dict(bound.arguments)
        cred = credential_provider(f"tool:{resolved_name}")
        ctx = list(context_provider()) if context_provider else []
        auth = client.authorize(
            runtime_id=runtime_id,
            tool=resolved_name,
            arguments=raw_arguments,
            credential=cred,
            capability_token=capability_token,
            context=ctx,
        )
        raw_out = fn(**auth.action["arguments"])
        return client.complete_output(
            runtime_id=runtime_id,
            action_id=auth.action_id,
            action=auth.action,
            output=raw_out,
        )

    return wrapper


def wrap_openai_tool(
    tool_obj: Any,
    *,
    client: AgentProofClient,
    runtime_id: str,
    credential_provider: Callable[[str], str],
    capability_token: Optional[str] = None,
    context_provider: Optional[Callable[[], Sequence[Dict[str, Any]]]] = None,
) -> Any:
    """
    Adapter for OpenAI Agents SDK `@function_tool` objects (`tool.on_invoke_tool` or callable).
    Also supports plain Python callables cleanly.
    """
    if hasattr(tool_obj, "on_invoke_tool") and hasattr(tool_obj, "name"):
        orig_invoke = tool_obj.on_invoke_tool
        name = str(tool_obj.name)

        async def guarded_invoke(ctx: Any, input_json: str) -> Any:
            import json

            parsed = json.loads(input_json) if isinstance(input_json, str) else dict(input_json)
            cred = credential_provider(f"tool:{name}")
            context_segs = list(context_provider()) if context_provider else []
            auth = client.authorize(
                runtime_id=runtime_id,
                tool=name,
                arguments=parsed,
                credential=cred,
                capability_token=capability_token,
                context=context_segs,
            )
            res = orig_invoke(ctx, json.dumps(auth.action["arguments"]))
            if inspect.isawaitable(res):
                res = await res
            return client.complete_output(
                runtime_id=runtime_id,
                action_id=auth.action_id,
                action=auth.action,
                output=res,
            )

        tool_obj.on_invoke_tool = guarded_invoke
        return tool_obj

    return guard_tool(
        tool_obj,
        client=client,
        runtime_id=runtime_id,
        credential_provider=credential_provider,
        capability_token=capability_token,
        context_provider=context_provider,
    )


def wrap_langgraph_tools(
    tools: Iterable[Any],
    *,
    client: AgentProofClient,
    runtime_id: str,
    credential_provider: Callable[[str], str],
    capability_token: Optional[str] = None,
    context_provider: Optional[Callable[[], Sequence[Dict[str, Any]]]] = None,
) -> List[Any]:
    """
    Wrap a sequence of LangGraph / LangChain StructuredTool objects (`func`, `coroutine`, or `_run`)
    or plain Python tool callables cleanly.
    """
    wrapped: List[Any] = []
    for t in tools:
        did_wrap = False
        name = str(getattr(t, "name", getattr(t, "__name__", "tool")))
        if hasattr(t, "func") and callable(t.func):
            t.func = guard_tool(
                t.func,
                client=client,
                runtime_id=runtime_id,
                tool_name=name,
                credential_provider=credential_provider,
                capability_token=capability_token,
                context_provider=context_provider,
            )
            did_wrap = True
        if hasattr(t, "coroutine") and callable(t.coroutine):
            orig_coro = t.coroutine

            @functools.wraps(orig_coro)
            async def guarded_coro(*args: Any, _orig: Callable[..., Any] = orig_coro, _name: str = name, **kwargs: Any) -> Any:
                sig = inspect.signature(_orig)
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                cred = credential_provider(f"tool:{_name}")
                ctx = list(context_provider()) if context_provider else []
                auth = client.authorize(
                    runtime_id=runtime_id,
                    tool=_name,
                    arguments=dict(bound.arguments),
                    credential=cred,
                    capability_token=capability_token,
                    context=ctx,
                )
                raw_out = await _orig(**auth.action["arguments"])
                return client.complete_output(runtime_id=runtime_id, action_id=auth.action_id, action=auth.action, output=raw_out)

            t.coroutine = guarded_coro
            did_wrap = True
        if did_wrap:
            wrapped.append(t)
        elif hasattr(t, "_run") and callable(t._run):
            t._run = guard_tool(
                t._run,
                client=client,
                runtime_id=runtime_id,
                tool_name=name,
                credential_provider=credential_provider,
                capability_token=capability_token,
                context_provider=context_provider,
            )
            wrapped.append(t)
        else:
            wrapped.append(
                guard_tool(
                    t,
                    client=client,
                    runtime_id=runtime_id,
                    credential_provider=credential_provider,
                    capability_token=capability_token,
                    context_provider=context_provider,
                )
            )
    return wrapped


class GuardedToolRegistry:
    """
    Production registry bridging standard `openai` Chat Completions / Ollama `/v1` function-calling
    schemas and tool dispatch through AgentProof 2.0 runtime enforcement & RecoveryDirective JSON.
    """

    def __init__(
        self,
        *,
        client: AgentProofClient,
        runtime_id: str,
        credential_provider: Callable[[str], str],
        capability_token: Optional[str] = None,
        context_provider: Optional[Callable[[], Sequence[Dict[str, Any]]]] = None,
    ) -> None:
        self._client = client
        self._runtime_id = runtime_id
        self._cred = credential_provider
        self._cap = capability_token
        self._ctx = context_provider
        self._tools: Dict[str, Callable[..., Any]] = {}
        self._schemas: List[Dict[str, Any]] = []
        self._param_schemas: Dict[str, Dict[str, Any]] = {}

    def register(
        self,
        name: str,
        fn: Callable[..., Any],
        *,
        description: str,
        parameters: Dict[str, Any],
    ) -> "GuardedToolRegistry":
        self._tools[name] = guard_tool(
            fn,
            client=self._client,
            runtime_id=self._runtime_id,
            tool_name=name,
            credential_provider=self._cred,
            capability_token=self._cap,
            context_provider=self._ctx,
        )
        self._param_schemas[name] = parameters
        self._schemas.append(
            {
                "type": "function",
                "function": {"name": name, "description": description, "parameters": parameters},
            }
        )
        return self

    def openai_tools(self) -> List[Dict[str, Any]]:
        return list(self._schemas)

    def execute_json(self, tool_name: str, arguments: str | Dict[str, Any]) -> str:
        """
        Execute an LLM-proposed tool call safely and return JSON string output or structured
        RecoveryDirective feedback (never silently bypassing unknown/uncontracted tools).
        """
        try:
            parsed = json.loads(arguments) if isinstance(arguments, str) else dict(arguments or {})
            if not isinstance(parsed, dict):
                raise ValueError("Tool arguments must decode to a JSON object")
            args = parsed
        except (ValueError, json.JSONDecodeError) as exc:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Invalid tool arguments: {exc}",
                    "expectedParameters": self._param_schemas.get(tool_name),
                }
            )
        fn = self._tools.get(tool_name)
        try:
            if fn is None:
                # Unknown tools still pass through authorize() so deny-by-default logs immutable ledger evidence.
                cred = self._cred(f"tool:{tool_name}")
                ctx = list(self._ctx()) if self._ctx else []
                self._client.authorize(
                    runtime_id=self._runtime_id,
                    tool=tool_name,
                    arguments=args,
                    credential=cred,
                    capability_token=self._cap,
                    context=ctx,
                )
                return json.dumps({"ok": False, "error": f"Unknown tool: {tool_name}"})
            result = fn(**args)
            return json.dumps({"ok": True, "result": result})
        except AgentProofBlockedError as blocked:
            return json.dumps(
                {
                    "ok": False,
                    "blocked": True,
                    "stage": blocked.stage,
                    "code": blocked.code,
                    "reasons": [blocked.code],
                    "directive": (
                        {
                            "recoverable": bool(blocked.directive.raw.get("recoverable", bool(blocked.directive.suggested_alternatives))),
                            "reasonCode": blocked.directive.reason,
                            "suggestedTargets": list(blocked.directive.suggested_alternatives),
                            "suggestedAlternatives": list(blocked.directive.suggested_alternatives),
                            "guidance": blocked.directive.remediation,
                        }
                        if blocked.directive
                        else None
                    ),
                }
            )
        except AgentProofApprovalRequiredError as held:
            return json.dumps({"ok": False, "approvalRequired": True, "actionId": held.action_id, "reasons": list(held.reasons)})
        except TypeError as exc:
            return json.dumps(
                {
                    "ok": False,
                    "error": f"Argument mismatch for {tool_name}: {exc}",
                    "expectedParameters": self._param_schemas.get(tool_name),
                }
            )

    def dispatch_openai_tool_call(self, tool_call: Any) -> str:
        fn_obj = getattr(tool_call, "function", None)
        if fn_obj is None and isinstance(tool_call, dict):
            fn_obj = tool_call.get("function") or {}
        name = getattr(fn_obj, "name", None) if not isinstance(fn_obj, dict) else fn_obj.get("name")
        raw_args = getattr(fn_obj, "arguments", None) if not isinstance(fn_obj, dict) else fn_obj.get("arguments")
        return self.execute_json(str(name or ""), raw_args or "{}")


def wrap_crewai_tool(
    tool_obj: Any,
    *,
    client: AgentProofClient,
    runtime_id: str,
    credential_provider: Callable[[str], str],
    capability_token: Optional[str] = None,
    context_provider: Optional[Callable[[], Sequence[Dict[str, Any]]]] = None,
) -> Any:
    """Wrap a CrewAI BaseTool (`_run` method) or plain callable with full AgentProof enforcement."""
    if hasattr(tool_obj, "_run") and callable(tool_obj._run):
        name = str(getattr(tool_obj, "name", tool_obj.__class__.__name__))
        tool_obj._run = guard_tool(
            tool_obj._run,
            client=client,
            runtime_id=runtime_id,
            tool_name=name,
            credential_provider=credential_provider,
            capability_token=capability_token,
            context_provider=context_provider,
        )
        return tool_obj

    return guard_tool(
        tool_obj,
        client=client,
        runtime_id=runtime_id,
        credential_provider=credential_provider,
        capability_token=capability_token,
        context_provider=context_provider,
    )


def mcp_proxy_command(
    *,
    mandate_file: str,
    upstream_command: str,
    upstream_args: Sequence[str] = (),
    state_file: Optional[str] = None,
    evidence_file: Optional[str] = None,
    hardened: bool = True,
    sentinel: bool = True,
    sandbox: bool = False,
    bridge_proxy_script: str = "src/mcp-proxy.ts",
) -> Dict[str, Any]:
    """Build a standard MCP client server config entry routing an upstream MCP server through AgentProof proxy."""
    args: List[str] = [bridge_proxy_script, "--mandate", mandate_file]
    if hardened:
        args.append("--hardened")
    if sentinel:
        args.append("--sentinel")
    if sandbox:
        args.append("--sandbox")
    if state_file:
        args.extend(["--state", state_file])
    if evidence_file:
        args.extend(["--evidence", evidence_file])
    args.append("--")
    args.append(upstream_command)
    args.extend(upstream_args)
    return {"command": "node", "args": args}
