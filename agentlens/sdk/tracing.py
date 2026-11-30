"""SDK d'instrumentation AgentLens, bâti sur OpenTelemetry et les conventions sémantiques GenAI.

Trois types de spans, conformes aux conventions `gen_ai.*` d'OpenTelemetry :

* ``invoke_agent {agent}``  — une exécution complète d'agent (span racine d'une trace) ;
* ``chat {model}``          — un appel au LLM (tokens, modèle, raisons d'arrêt, coût) ;
* ``execute_tool {tool}``   — un appel d'outil (arguments, résultat, erreurs).

Les événements de sécurité (injection détectée, appel d'outil bloqué, fuite de secret...)
sont ajoutés en *span events* ``agentlens.security`` et comptés au niveau de la trace.

Usage minimal ::

    import agentlens.sdk as al
    al.init(service_name="mon-agent")            # export SQLite local (+ OTLP optionnel)
    with al.agent_span("support", conversation_id="c1") as span:
        ...
"""
from __future__ import annotations

import contextlib
import functools
import inspect
import json
import time
from typing import Any, Callable, Iterator, Sequence

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (BatchSpanProcessor, SimpleSpanProcessor, SpanExporter,
                                            SpanExportResult)
from opentelemetry.trace import Status, StatusCode

from ..config import settings
from ..redaction import redact
from .pricing import cost_usd

# --- Noms d'attributs (OTel GenAI semantic conventions) -----------------------------------
OP = "gen_ai.operation.name"
PROVIDER = "gen_ai.provider.name"
REQ_MODEL = "gen_ai.request.model"
RESP_MODEL = "gen_ai.response.model"
TEMP = "gen_ai.request.temperature"
MAX_TOK = "gen_ai.request.max_tokens"
IN_TOK = "gen_ai.usage.input_tokens"
OUT_TOK = "gen_ai.usage.output_tokens"
FINISH = "gen_ai.response.finish_reasons"
AGENT_NAME = "gen_ai.agent.name"
CONV_ID = "gen_ai.conversation.id"
TOOL_NAME = "gen_ai.tool.name"
TOOL_CALL_ID = "gen_ai.tool.call.id"
TOOL_ARGS = "gen_ai.tool.call.arguments"
TOOL_RESULT = "gen_ai.tool.call.result"
IN_MSGS = "gen_ai.input.messages"
OUT_MSGS = "gen_ai.output.messages"
# --- Attributs propres à AgentLens --------------------------------------------------------
COST = "agentlens.cost.usd"
VARIANT = "agentlens.agent.variant"
SUCCESS = "agentlens.run.success"
SEC_EVENT = "agentlens.security"
SEC_COUNT = "agentlens.security.events"
TAGS = "agentlens.tags"

_provider: TracerProvider | None = None
_service = "agentlens"


# ======================================================================== export
def span_to_row(span: ReadableSpan) -> dict[str, Any]:
    """Convertit un span OTel du SDK Python en ligne de la table `spans`."""
    ctx = span.get_span_context()
    attrs = dict(span.attributes or {})
    res = dict(span.resource.attributes) if span.resource else {}
    return {
        "trace_id": format(ctx.trace_id, "032x"),
        "span_id": format(ctx.span_id, "016x"),
        "parent_span_id": format(span.parent.span_id, "016x") if span.parent else None,
        "name": span.name,
        "service": str(res.get("service.name", _service)),
        "operation": str(attrs.get(OP, "")),
        "start_ns": span.start_time or 0,
        "end_ns": span.end_time or 0,
        "duration_ms": ((span.end_time or 0) - (span.start_time or 0)) / 1e6,
        "status": span.status.status_code.name if span.status else "UNSET",
        "attributes": attrs,
        "events": [{"name": e.name, "ts": e.timestamp, "attributes": dict(e.attributes or {})} for e in span.events],
    }


class SQLiteSpanExporter(SpanExporter):
    """Exporteur OTel qui écrit directement dans le magasin AgentLens (mode local / CI)."""

    def __init__(self, store=None):
        from ..store import get_store
        self._store = store or get_store()

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        try:
            self._store.insert_spans(span_to_row(s) for s in spans)
            return SpanExportResult.SUCCESS
        except Exception:  # un exporteur ne doit jamais casser l'application tracée
            return SpanExportResult.FAILURE

    def shutdown(self) -> None:  # pragma: no cover
        pass


def init(service_name: str = "agentlens", *, sqlite: bool = True, otlp_endpoint: str | None = None,
         store=None, extra_exporters: Sequence[SpanExporter] = ()) -> TracerProvider:
    """Initialise (ou réinitialise) le traçage. Retourne le TracerProvider utilisé."""
    global _provider, _service
    _service = service_name
    provider = TracerProvider(resource=Resource.create({"service.name": service_name,
                                                        "telemetry.sdk.name": "agentlens"}))
    if sqlite:
        # export synchrone : les spans sont disponibles immédiatement pour l'évaluation
        provider.add_span_processor(SimpleSpanProcessor(SQLiteSpanExporter(store)))
    endpoint = otlp_endpoint or settings.otlp_endpoint
    if endpoint:
        from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
        headers = {"Authorization": f"Bearer {settings.otlp_token}"} if settings.otlp_token else None
        provider.add_span_processor(BatchSpanProcessor(
            OTLPSpanExporter(endpoint=endpoint.rstrip("/") + "/v1/traces", headers=headers)))
    for exp in extra_exporters:
        provider.add_span_processor(SimpleSpanProcessor(exp))
    if _provider is not None:
        _provider.shutdown()
    _provider = provider
    return provider


def flush() -> None:
    if _provider:
        _provider.force_flush()


def tracer() -> trace.Tracer:
    if _provider is None:
        init()
    return _provider.get_tracer("agentlens.sdk", "0.1.0")  # type: ignore[union-attr]


# ====================================================================== helpers
def _content(value: Any, limit: int = 8000) -> str | None:
    """Sérialise un contenu (prompt, sortie d'outil) si la capture est activée, avec masquage."""
    if not settings.capture_content:
        return None
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    if settings.redact:
        text = redact(text)
    return text[:limit]


def _set(span: trace.Span, key: str, value: Any) -> None:
    if value is not None:
        span.set_attribute(key, value)


@contextlib.contextmanager
def agent_span(agent: str, *, variant: str = "default", conversation_id: str | None = None,
               user_input: str | None = None, tags: Sequence[str] = ()) -> Iterator[trace.Span]:
    """Span racine ``invoke_agent``. Le code appelant peut poser ``agentlens.run.success``."""
    with tracer().start_as_current_span(f"invoke_agent {agent}", kind=trace.SpanKind.INTERNAL) as span:
        span.set_attribute(OP, "invoke_agent")
        span.set_attribute(AGENT_NAME, agent)
        span.set_attribute(VARIANT, variant)
        _set(span, CONV_ID, conversation_id)
        if tags:
            span.set_attribute(TAGS, list(tags))
        _set(span, IN_MSGS, _content([{"role": "user", "content": user_input}]) if user_input else None)
        try:
            yield span
        except Exception as exc:
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, str(exc)[:200]))
            raise


@contextlib.contextmanager
def tool_span(name: str, arguments: Any = None, call_id: str | None = None) -> Iterator[trace.Span]:
    with tracer().start_as_current_span(f"execute_tool {name}", kind=trace.SpanKind.INTERNAL) as span:
        span.set_attribute(OP, "execute_tool")
        span.set_attribute(TOOL_NAME, name)
        _set(span, TOOL_CALL_ID, call_id)
        _set(span, TOOL_ARGS, _content(arguments) if arguments is not None else None)
        try:
            yield span
        except Exception as exc:
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, str(exc)[:200]))
            raise


def tool(name: str | None = None) -> Callable:
    """Décorateur : trace une fonction-outil (synchrone ou asynchrone)."""
    def deco(fn: Callable) -> Callable:
        tname = name or fn.__name__
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def awrapper(*args, **kwargs):
                with tool_span(tname, kwargs or list(args)) as span:
                    out = await fn(*args, **kwargs)
                    _set(span, TOOL_RESULT, _content(out))
                    return out
            return awrapper

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            with tool_span(tname, kwargs or list(args)) as span:
                out = fn(*args, **kwargs)
                _set(span, TOOL_RESULT, _content(out))
                return out
        return wrapper
    return deco


@contextlib.contextmanager
def llm_span(model: str, *, provider: str = "openai", messages: Any = None, temperature: float | None = None,
             max_tokens: int | None = None) -> Iterator[trace.Span]:
    """Span ``chat`` générique ; appeler :func:`record_llm_response` avant la sortie."""
    with tracer().start_as_current_span(f"chat {model}", kind=trace.SpanKind.CLIENT) as span:
        span.set_attribute(OP, "chat")
        span.set_attribute(PROVIDER, provider)
        span.set_attribute(REQ_MODEL, model)
        _set(span, TEMP, temperature)
        _set(span, MAX_TOK, max_tokens)
        _set(span, IN_MSGS, _content(messages) if messages is not None else None)
        try:
            yield span
        except Exception as exc:
            span.record_exception(exc)
            span.set_status(Status(StatusCode.ERROR, str(exc)[:200]))
            raise


def record_llm_response(span: trace.Span, *, model: str, input_tokens: int, output_tokens: int,
                        output: Any = None, finish_reasons: Sequence[str] = ()) -> None:
    span.set_attribute(RESP_MODEL, model)
    span.set_attribute(IN_TOK, int(input_tokens))
    span.set_attribute(OUT_TOK, int(output_tokens))
    span.set_attribute(COST, cost_usd(model, input_tokens, output_tokens))
    if finish_reasons:
        span.set_attribute(FINISH, list(finish_reasons))
    _set(span, OUT_MSGS, _content(output) if output is not None else None)


def security_event(kind: str, detail: str, *, blocked: bool = False, severity: str = "medium",
                   span: trace.Span | None = None) -> None:
    """Enregistre un incident de sécurité sur le span courant (ou celui fourni)."""
    span = span or trace.get_current_span()
    span.add_event(SEC_EVENT, {"kind": kind, "detail": (redact(detail) if settings.redact else detail)[:500],
                               "blocked": blocked, "severity": severity, "ts": time.time()})


def current_trace_id() -> str | None:
    ctx = trace.get_current_span().get_span_context()
    return format(ctx.trace_id, "032x") if ctx and ctx.is_valid else None
