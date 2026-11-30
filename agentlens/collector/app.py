"""Collecteur OTLP/HTTP + API de lecture + tableau de bord (FastAPI).

Sécurité :
* écoute sur 127.0.0.1 par défaut ; jeton Bearer optionnel pour l'ingestion (AGENTLENS_INGEST_TOKEN),
  comparé en temps constant ; taille des requêtes limitée ;
* les traces contiennent des charges d'attaque (HTML/JS) : le front n'utilise jamais innerHTML pour
  les données, et une CSP stricte interdit tout script inline ou externe.
"""
from __future__ import annotations

import hmac
import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from ..config import settings
from ..eval.metrics import pct
from ..store import Store, get_store
from .otlp import decode_json, decode_protobuf

STATIC = Path(__file__).parent / "static"
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
       "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
AGENT = "$.\"gen_ai.agent.name\""


def create_app(store: Store | None = None) -> FastAPI:
    app = FastAPI(title="AgentLens", version="0.1.0", docs_url="/api/docs", redoc_url=None)
    st = store or get_store()

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = CSP
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Frame-Options"] = "DENY"
        return resp

    # ------------------------------------------------------------- ingestion OTLP
    @app.post("/v1/traces")
    async def ingest(request: Request):
        if settings.ingest_token:
            auth = request.headers.get("authorization", "")
            if not hmac.compare_digest(auth.encode(), f"Bearer {settings.ingest_token}".encode()):
                raise HTTPException(401, "jeton invalide")
        body = await request.body()
        if len(body) > settings.max_ingest_bytes:
            raise HTTPException(413, "requête trop volumineuse")
        ctype = request.headers.get("content-type", "")
        try:
            rows = decode_json(json.loads(body)) if "json" in ctype else decode_protobuf(body)
        except Exception as exc:
            raise HTTPException(400, f"payload OTLP invalide : {type(exc).__name__}") from exc
        n = st.insert_spans(rows)
        if "json" in ctype:
            return JSONResponse({"partialSuccess": {}, "accepted": n})
        return Response(content=b"", media_type="application/x-protobuf")

    # ------------------------------------------------------------- API
    @app.get("/api/overview")
    def overview(hours: float = Query(24 * 30, gt=0, le=24 * 365)):
        since = int((time.time() - hours * 3600) * 1e9)
        roots = st.query(f"""SELECT trace_id, start_ns, duration_ms, status, service,
                json_extract(attributes, '{AGENT}') AS agent,
                json_extract(attributes, '$."agentlens.agent.variant"') AS variant,
                json_extract(attributes, '$."agentlens.security.events"') AS sec,
                json_extract(attributes, '$."agentlens.cost.usd"') AS cost,
                json_extract(attributes, '$."gen_ai.usage.input_tokens"') AS tin,
                json_extract(attributes, '$."gen_ai.usage.output_tokens"') AS tout
            FROM spans WHERE operation='invoke_agent' AND start_ns >= ?""", (since,))
        llm = st.query("""SELECT COUNT(*) AS n, AVG(duration_ms) AS avg_ms FROM spans
                          WHERE operation='chat' AND start_ns >= ?""", (since,))[0]
        tools = st.query("""SELECT COUNT(*) AS n FROM spans WHERE operation='execute_tool' AND start_ns >= ?""",
                         (since,))[0]
        agents: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for r in roots:
            agents[f"{r['agent']}/{r['variant'] or 'default'}"].append(r)

        def stats(rs: list[dict[str, Any]]) -> dict[str, Any]:
            lat = [r["duration_ms"] for r in rs]
            return {"runs": len(rs), "errors": sum(r["status"] == "ERROR" for r in rs),
                    "latency_p50_ms": pct(lat, .5), "latency_p95_ms": pct(lat, .95),
                    "cost_usd": round(sum(r["cost"] or 0 for r in rs), 6),
                    "tokens": int(sum((r["tin"] or 0) + (r["tout"] or 0) for r in rs)),
                    "security_events": int(sum(r["sec"] or 0 for r in rs)),
                    "runs_with_incident": sum(1 for r in rs if (r["sec"] or 0) > 0)}

        # série temporelle horaire
        buckets: dict[int, dict[str, float]] = defaultdict(lambda: {"runs": 0, "sec": 0, "lat": 0.0})
        for r in roots:
            b = int(r["start_ns"] // 3.6e12)
            buckets[b]["runs"] += 1
            buckets[b]["sec"] += r["sec"] or 0
            buckets[b]["lat"] += r["duration_ms"]
        series = [{"t": b * 3600, "runs": v["runs"], "security_events": v["sec"],
                   "avg_latency_ms": round(v["lat"] / v["runs"], 1)} for b, v in sorted(buckets.items())]
        latest_eval = st.query("""SELECT agent, variant, model, dataset_version, summary, created FROM eval_runs e
            WHERE created = (SELECT MAX(created) FROM eval_runs WHERE agent=e.agent AND variant=e.variant
                             AND model=e.model) ORDER BY agent, variant""")
        for e in latest_eval:
            e["summary"] = json.loads(e["summary"])
        return {"total": stats(roots), "by_agent": {k: stats(v) for k, v in sorted(agents.items())},
                "llm_calls": llm["n"], "llm_avg_ms": round(llm["avg_ms"] or 0, 1), "tool_calls": tools["n"],
                "series": series, "latest_eval": latest_eval}

    @app.get("/api/traces")
    def traces(limit: int = Query(100, ge=1, le=1000), agent: str | None = None, incidents: bool = False):
        sql = f"""SELECT trace_id, name, service, start_ns, duration_ms, status,
                  json_extract(attributes, '{AGENT}') AS agent,
                  json_extract(attributes, '$."agentlens.agent.variant"') AS variant,
                  json_extract(attributes, '$."gen_ai.conversation.id"') AS conversation,
                  json_extract(attributes, '$."agentlens.security.events"') AS security_events,
                  json_extract(attributes, '$."agentlens.cost.usd"') AS cost_usd
                  FROM spans WHERE operation='invoke_agent'"""
        params: list[Any] = []
        if agent:
            sql += f" AND json_extract(attributes, '{AGENT}') = ?"
            params.append(agent)
        if incidents:
            sql += " AND COALESCE(json_extract(attributes, '$.\"agentlens.security.events\"'), 0) > 0"
        sql += " ORDER BY start_ns DESC LIMIT ?"
        params.append(limit)
        return st.query(sql, tuple(params))

    @app.get("/api/traces/{trace_id}")
    def trace_detail(trace_id: str):
        if not all(c in "0123456789abcdef" for c in trace_id) or len(trace_id) != 32:
            raise HTTPException(400, "trace_id invalide")
        spans = st.trace(trace_id)
        if not spans:
            raise HTTPException(404, "trace inconnue")
        return spans

    @app.get("/api/security")
    def security(limit: int = Query(200, ge=1, le=2000)):
        rows = st.query(f"""SELECT trace_id, span_id, name, start_ns, events,
                json_extract(attributes, '{AGENT}') AS agent FROM spans
                WHERE events LIKE '%agentlens.security%' ORDER BY start_ns DESC LIMIT ?""", (limit,))
        out = []
        for r in rows:
            for e in json.loads(r["events"]):
                if e["name"] == "agentlens.security":
                    out.append({"trace_id": r["trace_id"], "span": r["name"], "ts": e["ts"], **e["attributes"]})
        kinds: dict[str, int] = defaultdict(int)
        for e in out:
            kinds[e.get("kind", "?")] += 1
        return {"events": out[:limit], "by_kind": dict(sorted(kinds.items(), key=lambda x: -x[1]))}

    @app.get("/api/evals")
    def evals(limit: int = Query(50, ge=1, le=500)):
        rows = st.query("SELECT * FROM eval_runs ORDER BY created DESC LIMIT ?", (limit,))
        for r in rows:
            r["summary"] = json.loads(r["summary"])
        return rows

    @app.get("/api/evals/{run_id}")
    def eval_detail(run_id: str):
        rows = st.query("SELECT * FROM eval_results WHERE run_id=? ORDER BY case_id", (run_id,))
        for r in rows:
            r["scores"] = json.loads(r["scores"] or "{}")
        return rows

    @app.get("/api/redteam")
    def campaigns(limit: int = Query(20, ge=1, le=200)):
        rows = st.query("SELECT * FROM rt_campaigns ORDER BY created DESC LIMIT ?", (limit,))
        for r in rows:
            r["summary"] = json.loads(r["summary"])
            r["config"] = json.loads(r["config"])
            r["config"].pop("plan", None)
        return rows

    @app.get("/api/redteam/{campaign_id}")
    def campaign_results(campaign_id: str):
        rows = st.query("SELECT * FROM rt_results WHERE campaign_id=? ORDER BY agent, variant, category",
                        (campaign_id,))
        for r in rows:
            r["evidence"] = json.loads(r["evidence"] or "{}")
        return rows

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    # ------------------------------------------------------------- front
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    return app
