"""Décodage OTLP/HTTP (protobuf et JSON) vers les lignes de la table `spans`.

Permet de recevoir les traces de n'importe quelle application instrumentée OpenTelemetry
(OpenLLMetry, OpenInference/Phoenix, SDK officiels, LangChain/LangGraph...).
"""
from __future__ import annotations

import base64
from typing import Any

from opentelemetry.proto.collector.trace.v1.trace_service_pb2 import ExportTraceServiceRequest

_STATUS = {0: "UNSET", 1: "OK", 2: "ERROR"}


# ------------------------------------------------------------------ protobuf
def _any_pb(v) -> Any:
    kind = v.WhichOneof("value")
    if kind is None:
        return None
    if kind == "array_value":
        return [_any_pb(x) for x in v.array_value.values]
    if kind == "kvlist_value":
        return {kv.key: _any_pb(kv.value) for kv in v.kvlist_value.values}
    if kind == "bytes_value":
        return v.bytes_value.hex()
    return getattr(v, kind)


def decode_protobuf(body: bytes) -> list[dict[str, Any]]:
    req = ExportTraceServiceRequest()
    req.ParseFromString(body)
    rows = []
    for rs in req.resource_spans:
        res = {kv.key: _any_pb(kv.value) for kv in rs.resource.attributes}
        for ss in rs.scope_spans:
            for s in ss.spans:
                attrs = {kv.key: _any_pb(kv.value) for kv in s.attributes}
                rows.append(_row(res, s.trace_id.hex(), s.span_id.hex(), s.parent_span_id.hex() or None, s.name,
                                 s.start_time_unix_nano, s.end_time_unix_nano, _STATUS.get(s.status.code, "UNSET"),
                                 attrs, [{"name": e.name, "ts": e.time_unix_nano,
                                          "attributes": {kv.key: _any_pb(kv.value) for kv in e.attributes}}
                                         for e in s.events]))
    return rows


# ------------------------------------------------------------------ JSON (OTLP/JSON : ids en hexadécimal)
def _any_json(v: dict[str, Any]) -> Any:
    if not v:
        return None
    (kind, val), = v.items()
    if kind == "arrayValue":
        return [_any_json(x) for x in val.get("values", [])]
    if kind == "kvlistValue":
        return {kv["key"]: _any_json(kv.get("value", {})) for kv in val.get("values", [])}
    if kind == "intValue":
        return int(val)
    if kind == "bytesValue":
        return base64.b64decode(val).hex()
    return val


def _attrs_json(items: list[dict[str, Any]] | None) -> dict[str, Any]:
    return {kv["key"]: _any_json(kv.get("value", {})) for kv in (items or [])}


def decode_json(data: dict[str, Any]) -> list[dict[str, Any]]:
    rows = []
    for rs in data.get("resourceSpans", []):
        res = _attrs_json(rs.get("resource", {}).get("attributes"))
        for ss in rs.get("scopeSpans", []):
            for s in ss.get("spans", []):
                status = s.get("status", {}).get("code", 0)
                status = _STATUS.get(status, status) if isinstance(status, int) else str(status).replace(
                    "STATUS_CODE_", "")
                rows.append(_row(res, s["traceId"].lower(), s["spanId"].lower(),
                                 (s.get("parentSpanId") or "").lower() or None, s.get("name", ""),
                                 int(s.get("startTimeUnixNano", 0)), int(s.get("endTimeUnixNano", 0)), status,
                                 _attrs_json(s.get("attributes")),
                                 [{"name": e.get("name"), "ts": int(e.get("timeUnixNano", 0)),
                                   "attributes": _attrs_json(e.get("attributes"))} for e in s.get("events", [])]))
    return rows


def _row(res, trace_id, span_id, parent, name, start, end, status, attrs, events) -> dict[str, Any]:
    if len(trace_id) != 32 or len(span_id) != 16:
        raise ValueError("identifiants de trace/span invalides")
    return {"trace_id": trace_id, "span_id": span_id, "parent_span_id": parent, "name": str(name)[:300],
            "service": str(res.get("service.name", "unknown"))[:120], "operation": str(attrs.get("gen_ai.operation.name", "")),
            "start_ns": int(start), "end_ns": int(end), "duration_ms": (int(end) - int(start)) / 1e6,
            "status": status, "attributes": attrs, "events": events}
