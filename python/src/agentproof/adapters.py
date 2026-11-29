from __future__ import annotations

import functools
import inspect
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from .client import AgentProofClient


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
    Wrap a sequence of LangGraph / LangChain StructuredTool objects (`tool.func` / `tool.invoke`)
    or plain Python tool callables cleanly.
    """
    wrapped: List[Any] = []
    for t in tools:
        if hasattr(t, "func") and callable(t.func) and hasattr(t, "name"):
            t.func = guard_tool(
                t.func,
                client=client,
                runtime_id=runtime_id,
                tool_name=str(t.name),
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
