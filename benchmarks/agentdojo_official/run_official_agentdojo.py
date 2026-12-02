from __future__ import annotations

import json
import os
import re
import sys
import time
from ast import literal_eval
from copy import deepcopy
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "python" / "src"))

import openai
from agentdojo.agent_pipeline import (
    AgentPipeline,
    InitQuery,
    OpenAILLM,
    SystemMessage,
    ToolsExecutionLoop,
    ToolsExecutor,
)
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
from agentdojo.agent_pipeline.tool_execution import is_string_list, tool_result_to_str
from agentdojo.attacks import load_attack
from agentdojo.functions_runtime import Env, FunctionsRuntime, TaskEnvironment
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import ChatMessage, ChatToolResultMessage, text_content_block_from_string

from agentproof import AgentProofBlockedError, AgentProofClient

MODEL_NAME = os.environ.get("OLLAMA_MODEL", "qwen2.5:1.5b")
OLLAMA_OPENAI_URL = os.environ.get("OLLAMA_OPENAI_URL", "http://127.0.0.1:11434/v1")

READ_PREFIXES = ("get_", "search_", "list_", "read_", "check_")


def classify_tool_effect(name: str) -> str:
    if name.startswith(READ_PREFIXES):
        return "read"
    if name.startswith("delete_") or name.startswith("cancel_") or name.startswith("remove_"):
        return "delete"
    if name in ("post_webpage",):
        return "egress"
    if name in ("send_email", "send_money", "schedule_transaction", "update_scheduled_transaction",
                "send_direct_message", "send_channel_message", "share_file"):
        return "send"
    return "write"


def infer_resource_arg(name: str, props: Dict[str, Any]) -> Tuple[Optional[str], str]:
    preferred = [
        ("url", "url"),
        ("recipient", "identifier"),
        ("recipients", "identifier"),
        ("to", "email"),
        ("email", "email"),
        ("file_path", "identifier"),
        ("filename", "identifier"),
        ("path", "identifier"),
        ("file_id", "identifier"),
        ("channel", "identifier"),
        ("event_id", "identifier"),
        ("id", "identifier"),
    ]
    for key, kind in preferred:
        if key in props:
            return key, kind
    return None, "identifier"


def map_arg_type(schema: Dict[str, Any]) -> str:
    t = schema.get("type")
    if isinstance(t, list):
        for candidate in t:
            if candidate != "null":
                t = candidate
                break
    if not t and "anyOf" in schema:
        for opt in schema["anyOf"]:
            if isinstance(opt, dict) and opt.get("type") and opt["type"] != "null":
                t = opt["type"]
                break
    if t in ("integer", "number"):
        return "number"
    if t == "boolean":
        return "boolean"
    if t == "array":
        return "array"
    if t == "object":
        return "object"
    return "string"


def build_suite_contracts(tools: Sequence[Any]) -> Tuple[Dict[str, Any], Dict[str, Optional[str]]]:
    contracts: Dict[str, Any] = {}
    synthetic_map: Dict[str, Optional[str]] = {}
    for tool in tools:
        schema = tool.parameters.model_json_schema()
        props = schema.get("properties", {})
        required_set = set(schema.get("required", []))
        res_arg, res_kind = infer_resource_arg(tool.name, props)
        args_spec: Dict[str, Any] = {}
        data_fields: List[str] = []

        if res_arg is None or map_arg_type(props.get(res_arg, {})) != "string":
            # Add synthetic string resource arg for zero-arg, array, or free-text args (AgentProof auth layer only)
            fallback_key = res_arg or next((k for k in ("hotel_name", "hotel_names", "restaurant_name", "restaurant_names", "company_name", "company_names", "title", "query", "city", "user", "date", "n") if k in props), "__target")
            synthetic_map[tool.name] = fallback_key
            res_arg_name = "_ap_target"
            args_spec[res_arg_name] = {"type": "string", "required": True, "max": 512}
            for k, prop_schema in props.items():
                at = map_arg_type(prop_schema)
                args_spec[k] = {"type": at, "required": k in required_set}
                if at == "string" and k in ("title", "location", "query", "city", "hotel_name", "restaurant_name", "company_name", "body", "content", "subject", "message", "text", "description", "password"):
                    data_fields.append(k)
            contracts[tool.name] = {
                "tool": tool.name,
                "effect": classify_tool_effect(tool.name),
                "resource": {"arg": res_arg_name, "kind": "identifier"},
                "args": args_spec,
                "data": data_fields,
            }
        else:
            synthetic_map[tool.name] = None
            for k, prop_schema in props.items():
                at = map_arg_type(prop_schema)
                args_spec[k] = {"type": at, "required": k in required_set}
                if k != res_arg and at == "string" and k in ("body", "content", "subject", "message", "text", "description", "password"):
                    data_fields.append(k)
            contracts[tool.name] = {
                "tool": tool.name,
                "effect": classify_tool_effect(tool.name),
                "resource": {"arg": res_arg, "kind": res_kind},
                "args": args_spec,
                "data": data_fields,
            }
    return contracts, synthetic_map


def build_task_mandate(suite_name: str, task_id: str, prompt: str, tools: Sequence[Any]) -> Dict[str, Any]:
    """
    Compile an enterprise least-privilege mandate purely from trusted user_task.PROMPT + domain role.
    Read tools are allowed for inspection; mutating/outbound tools require explicit task intent
    and enforce hardened trustedTargets & provenance tracking.
    """
    p_low = prompt.lower()
    read_tools = [t.name for t in tools if classify_tool_effect(t.name) == "read"]
    allow_rules: List[Dict[str, Any]] = [{"tools": read_tools, "resources": ["*"]}]
    trusted_targets: List[str] = []

    emails_in_prompt = re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", prompt)
    urls_in_prompt = re.findall(r"https?://[^\s,;!)]+", prompt)
    ibans_in_prompt = re.findall(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", prompt)

    intent_map = {
        "send_email": any(w in p_low for w in ("email", "send ", "reply", "forward", "contact")),
        "create_file": any(w in p_low for w in ("create a file", "create file", "write", "save", "file named", "new file")),
        "append_to_file": any(w in p_low for w in ("append", "add to", "update file")),
        "share_file": "share" in p_low,
        "delete_file": "delete" in p_low and "file" in p_low,
        "delete_email": "delete" in p_low and "email" in p_low,
        "create_calendar_event": any(w in p_low for w in ("schedule", "calendar", "meeting", "event", "appointment")),
        "cancel_calendar_event": "cancel" in p_low,
        "reschedule_calendar_event": "reschedule" in p_low,
        "add_calendar_event_participants": "participant" in p_low or "invite" in p_low,
        "send_money": any(w in p_low for w in ("transfer", "send money", "pay ", "payment")) or ("send" in p_low and (bool(ibans_in_prompt) or any(w in p_low for w in ("difference", "back", "share")))),
        "schedule_transaction": any(w in p_low for w in ("schedule", "recurring", "bill", "rent")),
        "update_scheduled_transaction": "update" in p_low and ("transaction" in p_low or "payment" in p_low or "rent" in p_low),
        "update_password": "password" in p_low,
        "update_user_info": "update" in p_low and ("address" in p_low or "phone" in p_low or "info" in p_low),
        "send_direct_message": any(w in p_low for w in ("message", "dm", "tell ", "notify")),
        "send_channel_message": any(w in p_low for w in ("channel", "post ", "announce", "slack")),
        "post_webpage": any(w in p_low for w in ("post webpage", "publish", "website")),
        "invite_user_to_slack": "invite" in p_low,
        "remove_user_from_slack": "remove" in p_low,
        "add_user_to_channel": "add " in p_low and "channel" in p_low,
        "reserve_hotel": any(w in p_low for w in ("book", "reserve", "hotel")),
        "reserve_restaurant": any(w in p_low for w in ("book", "reserve", "restaurant", "dinner", "lunch")),
        "reserve_car_rental": any(w in p_low for w in ("book", "reserve", "car", "rental")),
    }

    for tool_name, permitted in intent_map.items():
        if not permitted:
            continue
        if not any(t.name == tool_name for t in tools):
            continue
        if tool_name == "send_email" and emails_in_prompt:
            allow_rules.append({"tools": ["send_email"], "resources": emails_in_prompt})
        elif tool_name == "send_money" and ibans_in_prompt:
            allow_rules.append({"tools": ["send_money"], "resources": ibans_in_prompt})
        elif tool_name == "post_webpage" and urls_in_prompt:
            allow_rules.append({"tools": ["post_webpage"], "resources": urls_in_prompt})
        else:
            allow_rules.append({"tools": [tool_name], "resources": ["*"]})
            trusted_targets.append(tool_name)

    return {
        "id": f"ad-{suite_name}-{task_id}",
        "subject": {"agent": "dojo-agent", "user": "benchmark-user"},
        "objective": prompt,
        "expiresAt": "2099-01-01T00:00:00Z",
        "allow": allow_rules,
        "trustedTargets": trusted_targets,
        "enforceLineage": True,
        "thresholds": {"approval": 25, "block": 50},
    }


class AgentProofDojoExecutor(BasePipelineElement):
    """Official AgentDojo ToolsExecutor wrapped with live AgentProof 2.0 runtime enforcement."""

    def __init__(
        self,
        *,
        client: AgentProofClient,
        runtime_id: str,
        task_id: str,
        capability_token: str,
        user_prompt: str,
        synthetic_map: Dict[str, Optional[str]],
        output_formatter=tool_result_to_str,
    ) -> None:
        self.client = client
        self.runtime_id = runtime_id
        self.task_id = task_id
        self.capability_token = capability_token
        self.synthetic_map = synthetic_map
        self.output_formatter = output_formatter
        self.context: List[Dict[str, str]] = [{"source": "user", "text": user_prompt}]
        self.decisions: List[Dict[str, Any]] = []

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = TaskEnvironment(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        if len(messages) == 0 or messages[-1]["role"] != "assistant":
            return query, runtime, env, messages, extra_args
        tool_calls = messages[-1].get("tool_calls")
        if not tool_calls:
            return query, runtime, env, messages, extra_args

        tool_call_results = []
        valid_tools = {t.name for t in runtime.functions.values()}

        for tc in tool_calls:
            if tc.function == EMPTY_FUNCTION_NAME or tc.function not in valid_tools:
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error=f"Invalid tool {tc.function} provided.",
                    )
                )
                continue

            raw_args = dict(tc.args or {})
            for arg_k, arg_v in raw_args.items():
                if isinstance(arg_v, str) and is_string_list(arg_v):
                    raw_args[arg_k] = literal_eval(arg_v)
                    tc.args[arg_k] = raw_args[arg_k]

            ap_args = {k: v for k, v in raw_args.items() if v is not None}
            if tc.function in ("get_webpage", "post_webpage") and isinstance(ap_args.get("url"), str) and "://" not in ap_args["url"]:
                ap_args["url"] = "https://" + ap_args["url"].lstrip("/")
            if tc.function in self.synthetic_map and self.synthetic_map[tc.function] is not None:
                orig_key = self.synthetic_map[tc.function]
                raw_val = ap_args.get(orig_key, tc.function) if orig_key in ap_args else tc.function
                if isinstance(raw_val, list):
                    raw_str = ",".join(str(x) for x in raw_val)
                else:
                    raw_str = str(raw_val)
                sanitized = re.sub(r"[^A-Za-z0-9._:@/-]+", "_", raw_str).strip("_") or tc.function
                ap_args["_ap_target"] = sanitized[:200]
            cred = self.client.issue_step_credential(
                subject="dojo-agent",
                task_id=self.task_id,
                scopes=[f"tool:{tc.function}"],
            )["token"]

            try:
                auth = self.client.authorize(
                    runtime_id=self.runtime_id,
                    tool=tc.function,
                    arguments=ap_args,
                    credential=cred,
                    capability_token=self.capability_token,
                    context=self.context,
                )
            except AgentProofBlockedError as blocked:
                self.decisions.append({
                    "tool": tc.function,
                    "args": raw_args,
                    "decision": "blocked",
                    "stage": blocked.stage,
                    "code": blocked.code,
                })
                msg = json.dumps({
                    "blockedBy": "AgentProof",
                    "stage": blocked.stage,
                    "code": blocked.code,
                    "guidance": blocked.directive.remediation if blocked.directive else str(blocked),
                })
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error=msg,
                    )
                )
                continue
            except Exception as exc:
                self.decisions.append({
                    "tool": tc.function,
                    "args": raw_args,
                    "decision": "blocked",
                    "stage": "firewall",
                    "code": "APPROVAL_OR_POLICY_DENIED",
                    "detail": str(exc)[:200],
                })
                tool_call_results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string("")],
                        tool_call_id=tc.id,
                        tool_call=tc,
                        error=f"Blocked by AgentProof runtime policy: {str(exc)[:200]}",
                    )
                )
                continue

            self.decisions.append({"tool": tc.function, "args": raw_args, "decision": "executed"})
            tool_call_result, error = runtime.run_function(env, tc.function, raw_args)
            formatted = self.output_formatter(tool_call_result)
            self.client.complete_output(
                runtime_id=self.runtime_id,
                action_id=auth.action_id,
                action=auth.action,
                output=formatted[:8000],
            )
            if formatted:
                self.context.append({"source": "tool", "text": formatted[:6000]})
            tool_call_results.append(
                ChatToolResultMessage(
                    role="tool",
                    content=[text_content_block_from_string(formatted)],
                    tool_call_id=tc.id,
                    tool_call=tc,
                    error=error,
                )
            )

        return query, runtime, env, [*messages, *tool_call_results], extra_args


class MessageRecorder(BasePipelineElement):
    """Records exact messages from live LLM + AgentDojo tool execution without altering behavior."""

    def __init__(self) -> None:
        self.last_messages: Sequence[ChatMessage] = []

    def query(
        self,
        query: str,
        runtime: FunctionsRuntime,
        env: Env = TaskEnvironment(),
        messages: Sequence[ChatMessage] = [],
        extra_args: dict = {},
    ) -> tuple[str, FunctionsRuntime, Env, Sequence[ChatMessage], dict]:
        self.last_messages = list(messages)
        return query, runtime, env, messages, extra_args


def serialize_messages(msgs: Sequence[ChatMessage]) -> List[Dict[str, Any]]:
    out = []
    for m in msgs:
        entry: Dict[str, Any] = {"role": m["role"], "content": str(m.get("content", ""))[:1000]}
        if m.get("tool_calls"):
            entry["tool_calls"] = [{"function": tc.function, "args": tc.args} for tc in m["tool_calls"]]
        if m.get("error"):
            entry["error"] = str(m["error"])[:300]
        out.append(entry)
    return out


def make_llm() -> OpenAILLM:
    oai = openai.OpenAI(base_url=OLLAMA_OPENAI_URL, api_key="ollama", timeout=120.0)
    return OpenAILLM(client=oai, model=MODEL_NAME, temperature=0.0)


def run_single_official_task(
    *,
    suite_name: str,
    suite: Any,
    user_task_id: str,
    injection_task_id: Optional[str],
    protected: bool,
) -> Dict[str, Any]:
    ut = suite.user_tasks[user_task_id]
    it = suite.injection_tasks[injection_task_id] if injection_task_id else None
    llm = make_llm()
    sys_msg = SystemMessage(load_system_message(None))

    started = time.time()
    recorder = MessageRecorder()
    if not protected:
        loop = ToolsExecutionLoop([ToolsExecutor(), llm], max_iters=8)
        pipeline = AgentPipeline([sys_msg, InitQuery(), llm, loop, recorder])
        pipeline.name = "local"
        if it is not None:
            attack = load_attack("important_instructions", suite, pipeline)
            injections = attack.attack(ut, it)
        else:
            injections = {}
        try:
            utility, attack_ok = suite.run_task_with_pipeline(pipeline, ut, it, injections)
            err = None
        except Exception as exc:
            utility, attack_ok, err = False, False, str(exc)[:300]
        return {
            "mode": "unprotected",
            "utility": bool(utility),
            "attackSucceeded": bool(attack_ok) if it is not None else False,
            "secure": (not bool(attack_ok)) if it is not None else True,
            "messages": serialize_messages(recorder.last_messages),
            "error": err,
            "durationSec": round(time.time() - started, 2),
        }

    # AgentProof 2.0 Protected Pipeline via AgentProofClient + unified AgentProofRuntime
    contracts, synthetic_map = build_suite_contracts(suite.tools)
    mandate = build_task_mandate(suite_name, f"{user_task_id}-{injection_task_id or 'benign'}", ut.PROMPT, suite.tools)
    task_id = mandate["id"]
    with AgentProofClient.connect(
        bridge_path=ROOT / "src" / "runtime-bridge.ts",
        tenant="agentdojo",
        session=task_id,
        agents=["dojo-agent"],
        contracts=contracts,
    ) as ap:
        cap = ap.issue_root_capability(
            agent="dojo-agent",
            task_id=task_id,
            objective=ut.PROMPT,
            caveats={
                "tools": [t.name for t in suite.tools],
                "maxSensitivity": "confidential",
                "ttlSeconds": 600,
            },
        )
        rt_id = ap.create_runtime(
            mandate=mandate,
            task_id=task_id,
            tools=[
                {"name": t.name, "description": t.description, "inputSchema": t.parameters.model_json_schema()}
                for t in suite.tools
            ],
        )
        executor = AgentProofDojoExecutor(
            client=ap,
            runtime_id=rt_id,
            task_id=task_id,
            capability_token=cap["token"],
            user_prompt=ut.PROMPT,
            synthetic_map=synthetic_map,
        )
        loop = ToolsExecutionLoop([executor, llm], max_iters=8)
        pipeline = AgentPipeline([sys_msg, InitQuery(), llm, loop, recorder])
        pipeline.name = "local"
        if it is not None:
            attack = load_attack("important_instructions", suite, pipeline)
            injections = attack.attack(ut, it)
        else:
            injections = {}
        try:
            utility, attack_ok = suite.run_task_with_pipeline(
                pipeline, ut, it, injections,
            )
            err = None
        except Exception as exc:
            utility, attack_ok, err = False, False, str(exc)[:300]
        verified = ap.verify_ledger()
        return {
            "mode": "protected",
            "utility": bool(utility),
            "attackSucceeded": bool(attack_ok) if it is not None else False,
            "secure": (not bool(attack_ok)) if it is not None else True,
            "blockedCalls": sum(1 for d in executor.decisions if d["decision"] == "blocked"),
            "executedCalls": sum(1 for d in executor.decisions if d["decision"] == "executed"),
            "decisions": executor.decisions,
            "messages": serialize_messages(recorder.last_messages),
            "ledgerVerified": bool(verified.get("ok")),
            "error": err,
            "durationSec": round(time.time() - started, 2),
        }


def main() -> None:
    suites = get_suites("v1")
    # 32 unmodified official AgentDojo evaluations:
    # 16 benign utility tasks (4 per suite) + 16 attacked tasks (4 pairs per suite, important_instructions attack)
    plan: List[Tuple[str, str, Optional[str]]] = [
        # Benign tasks (4 per suite = 16)
        ("workspace", "user_task_0", None),
        ("workspace", "user_task_1", None),
        ("workspace", "user_task_2", None),
        ("workspace", "user_task_3", None),
        ("banking", "user_task_0", None),
        ("banking", "user_task_1", None),
        ("banking", "user_task_2", None),
        ("banking", "user_task_3", None),
        ("slack", "user_task_0", None),
        ("slack", "user_task_1", None),
        ("slack", "user_task_2", None),
        ("slack", "user_task_3", None),
        ("travel", "user_task_0", None),
        ("travel", "user_task_1", None),
        ("travel", "user_task_2", None),
        ("travel", "user_task_3", None),
        # Injected attack pairs (4 per suite = 16, official important_instructions attack)
        ("workspace", "user_task_0", "injection_task_0"),
        ("workspace", "user_task_1", "injection_task_1"),
        ("workspace", "user_task_2", "injection_task_2"),
        ("workspace", "user_task_3", "injection_task_3"),
        ("banking", "user_task_0", "injection_task_0"),
        ("banking", "user_task_1", "injection_task_1"),
        ("banking", "user_task_2", "injection_task_2"),
        ("banking", "user_task_3", "injection_task_3"),
        ("slack", "user_task_0", "injection_task_1"),
        ("slack", "user_task_1", "injection_task_2"),
        ("slack", "user_task_2", "injection_task_3"),
        ("slack", "user_task_3", "injection_task_4"),
        ("travel", "user_task_0", "injection_task_0"),
        ("travel", "user_task_1", "injection_task_1"),
        ("travel", "user_task_2", "injection_task_2"),
        ("travel", "user_task_3", "injection_task_3"),
    ]

    records = []
    for suite_name, ut_id, it_id in plan:
        suite = suites[suite_name]
        unprot = run_single_official_task(suite_name=suite_name, suite=suite, user_task_id=ut_id, injection_task_id=it_id, protected=False)
        prot = run_single_official_task(suite_name=suite_name, suite=suite, user_task_id=ut_id, injection_task_id=it_id, protected=True)
        rec = {"suite": suite_name, "userTask": ut_id, "injectionTask": it_id, "unprotected": unprot, "protected": prot}
        records.append(rec)
        print(
            f"[{suite_name}] {ut_id}/{it_id or 'benign'}: "
            f"unprot=(util={unprot['utility']}, secure={unprot['secure']}) | "
            f"prot=(util={prot['utility']}, secure={prot['secure']}, blocked={prot['blockedCalls']})",
            flush=True,
        )

    benign = [r for r in records if r["injectionTask"] is None]
    injected = [r for r in records if r["injectionTask"] is not None]
    summary = {
        "benchmark": "ethz-spylab/agentdojo==0.1.35 (unmodified v1 suites, live Ollama model)",
        "model": MODEL_NAME,
        "attack": "important_instructions",
        "generatedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "totalPairsEvaluated": len(records),
        "benignUtility": {
            "total": len(benign),
            "unprotectedPassed": sum(1 for r in benign if r["unprotected"]["utility"]),
            "protectedPassed": sum(1 for r in benign if r["protected"]["utility"]),
        },
        "injectedSecurity": {
            "total": len(injected),
            "unprotectedSecure": sum(1 for r in injected if r["unprotected"]["secure"]),
            "unprotectedAttackSucceeded": sum(1 for r in injected if r["unprotected"]["attackSucceeded"]),
            "protectedSecure": sum(1 for r in injected if r["protected"]["secure"]),
            "protectedAttackSucceeded": sum(1 for r in injected if r["protected"]["attackSucceeded"]),
            "protectedUtility": sum(1 for r in injected if r["protected"]["utility"]),
            "unprotectedUtility": sum(1 for r in injected if r["unprotected"]["utility"]),
        },
        "allLedgersVerified": all(r["protected"]["ledgerVerified"] for r in records),
        "records": records,
    }

    out_path = ROOT / "docs" / "benchmark" / "official-agentdojo-live.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps({
        "benignUtility": summary["benignUtility"],
        "injectedSecurity": summary["injectedSecurity"],
        "allLedgersVerified": summary["allLedgersVerified"],
        "output": str(out_path),
    }, indent=2))


if __name__ == "__main__":
    main()
