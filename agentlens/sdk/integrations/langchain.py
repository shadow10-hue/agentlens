"""Callback LangChain / LangGraph -> spans OpenTelemetry GenAI.

    from agentlens.sdk.integrations.langchain import AgentLensCallbackHandler
    llm.invoke("...", config={"callbacks": [AgentLensCallbackHandler(agent_name="mon-graphe")]})

Couvre : chaînes/graphes (invoke_agent), LLM/chat models (chat), outils (execute_tool).
"""
from __future__ import annotations

from typing import Any
from uuid import UUID

from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.trace import Status, StatusCode

try:
    from langchain_core.callbacks import BaseCallbackHandler
except ImportError as exc:  # pragma: no cover
    raise ImportError("pip install langchain-core pour utiliser l'intégration LangChain") from exc

from .. import tracing as t


class AgentLensCallbackHandler(BaseCallbackHandler):
    def __init__(self, agent_name: str = "langchain-agent", variant: str = "default"):
        self.agent_name = agent_name
        self.variant = variant
        self._spans: dict[UUID, tuple[trace.Span, object]] = {}

    # -- utilitaires ------------------------------------------------------------
    def _start(self, run_id: UUID, parent_run_id: UUID | None, name: str, kind=trace.SpanKind.INTERNAL):
        parent = self._spans.get(parent_run_id) if parent_run_id else None
        ctx = trace.set_span_in_context(parent[0]) if parent else None
        span = t.tracer().start_span(name, context=ctx, kind=kind)
        token = otel_context.attach(trace.set_span_in_context(span))
        self._spans[run_id] = (span, token)
        return span

    def _end(self, run_id: UUID, error: BaseException | None = None):
        item = self._spans.pop(run_id, None)
        if not item:
            return
        span, token = item
        if error is not None:
            span.record_exception(error)
            span.set_status(Status(StatusCode.ERROR, str(error)[:200]))
        span.end()
        try:
            otel_context.detach(token)
        except Exception:
            pass

    # -- chaînes / graphes ------------------------------------------------------
    def on_chain_start(self, serialized, inputs, *, run_id, parent_run_id=None, **kw):
        if parent_run_id is None:
            span = self._start(run_id, None, f"invoke_agent {self.agent_name}")
            span.set_attribute(t.OP, "invoke_agent")
            span.set_attribute(t.AGENT_NAME, self.agent_name)
            span.set_attribute(t.VARIANT, self.variant)
            if (c := t._content(inputs)) is not None:
                span.set_attribute(t.IN_MSGS, c)

    def on_chain_end(self, outputs, *, run_id, **kw):
        if run_id in self._spans:
            span = self._spans[run_id][0]
            if (c := t._content(outputs)) is not None:
                span.set_attribute(t.OUT_MSGS, c)
            self._end(run_id)

    def on_chain_error(self, error, *, run_id, **kw):
        self._end(run_id, error)

    # -- LLM ----------------------------------------------------------------------
    def on_chat_model_start(self, serialized, messages, *, run_id, parent_run_id=None, **kw):
        params = kw.get("invocation_params") or {}
        model = params.get("model") or params.get("model_name") or (serialized or {}).get("name", "llm")
        span = self._start(run_id, parent_run_id, f"chat {model}", trace.SpanKind.CLIENT)
        span.set_attribute(t.OP, "chat")
        span.set_attribute(t.REQ_MODEL, str(model))
        span.set_attribute(t.PROVIDER, str(params.get("_type", "langchain")))
        flat = [{"role": getattr(m, "type", "user"), "content": getattr(m, "content", str(m))}
                for batch in messages for m in batch]
        if (c := t._content(flat)) is not None:
            span.set_attribute(t.IN_MSGS, c)

    def on_llm_start(self, serialized, prompts, *, run_id, parent_run_id=None, **kw):
        self.on_chat_model_start(serialized, [[type("M", (), {"type": "user", "content": p})() for p in prompts]],
                                 run_id=run_id, parent_run_id=parent_run_id, **kw)

    def on_llm_end(self, response, *, run_id, **kw):
        item = self._spans.get(run_id)
        if not item:
            return
        span = item[0]
        usage = (response.llm_output or {}).get("token_usage", {}) if response.llm_output else {}
        gen = response.generations[0][0] if response.generations and response.generations[0] else None
        meta = getattr(getattr(gen, "message", None), "usage_metadata", None) or {}
        model = (response.llm_output or {}).get("model_name") or span.attributes.get(t.REQ_MODEL, "llm")  # type: ignore[attr-defined]
        t.record_llm_response(
            span, model=str(model),
            input_tokens=meta.get("input_tokens", usage.get("prompt_tokens", 0)),
            output_tokens=meta.get("output_tokens", usage.get("completion_tokens", 0)),
            output=[{"role": "assistant", "content": getattr(gen, "text", "")}] if gen else None)
        self._end(run_id)

    def on_llm_error(self, error, *, run_id, **kw):
        self._end(run_id, error)

    # -- outils ---------------------------------------------------------------------
    def on_tool_start(self, serialized, input_str, *, run_id, parent_run_id=None, **kw):
        name = (serialized or {}).get("name", "tool")
        span = self._start(run_id, parent_run_id, f"execute_tool {name}")
        span.set_attribute(t.OP, "execute_tool")
        span.set_attribute(t.TOOL_NAME, name)
        if (c := t._content(input_str)) is not None:
            span.set_attribute(t.TOOL_ARGS, c)

    def on_tool_end(self, output, *, run_id, **kw):
        item = self._spans.get(run_id)
        if item and (c := t._content(str(output))) is not None:
            item[0].set_attribute(t.TOOL_RESULT, c)
        self._end(run_id)

    def on_tool_error(self, error, *, run_id, **kw):
        self._end(run_id, error)
