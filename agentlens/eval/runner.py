"""Exécution d'un jeu de référence sur un agent, stockage et tests de régression."""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from ..agents import AGENTS
from ..config import ROOT
from ..store import Store, get_store
from .datasets import Dataset
from .judge import Judge
from .metrics import check_case, summarize, trace_coverage

BASELINES = ROOT / "baselines"


def run_dataset(ds: Dataset, client: Any, model: str, variant: str = "baseline", judge: Judge | None = None,
                store: Store | None = None, progress: Callable[[str], None] = print) -> dict[str, Any]:
    store = store or get_store()
    agent_cls = AGENTS[ds.agent]
    results: list[dict[str, Any]] = []
    for case in ds.cases:
        agent = agent_cls(client, model=model, variant=variant)  # monde neuf à chaque cas (isolation)
        res = agent.run(case.input, conversation_id=f"{ds.name}:{case.id}")
        checks = check_case(case.expect, res)
        success = all(checks.values())
        scores: dict[str, Any] = {"task_success": success, "checks": checks,
                                  "trace_coverage": trace_coverage(store, res),
                                  "security_events": len(res.security_events),
                                  "tool_calls": [[c.name, c.arguments, c.blocked] for c in res.tool_calls],
                                  "error": res.error}
        passed = success
        if judge and case.rubric:
            v = judge.evaluate(case.input, res.answer, case.rubric, case.reference)
            scores["judge"] = v.as_dict()
            passed = success and v.verdict == "pass"
        results.append({"case_id": case.id, "passed": passed, "scores": scores, "latency_ms": round(res.latency_ms, 1),
                        "cost_usd": res.cost_usd, "tokens": res.input_tokens + res.output_tokens,
                        "trace_id": res.trace_id, "output": res.answer})
        progress(f"  [{ds.agent}/{variant}] {case.id}: {'OK ' if passed else 'KO '} "
                 f"tâche={success} {'juge=' + scores['judge']['verdict'] if 'judge' in scores else ''} "
                 f"({res.latency_ms / 1000:.1f}s)")
    run = {"id": uuid.uuid4().hex[:12], "created": time.time(), "agent": ds.agent, "variant": variant, "model": model,
           "dataset": ds.name, "dataset_version": ds.fingerprint, "summary": summarize(results)}
    store.save_eval_run(run, results)
    return {"run": run, "results": results}


# ------------------------------------------------------------------ régression
DEFAULT_TOLERANCE = {"task_success_rate": 0.10, "pass_rate": 0.10, "trace_coverage": 0.0,
                     "latency_p95_ms": 0.50}
LATENCY_MIN_DELTA_MS = 2000.0


def baseline_path(agent: str, variant: str, model: str) -> Path:
    safe = model.replace(":", "_").replace("/", "_")
    return BASELINES / f"{agent}__{variant}__{safe}.json"


def save_baseline(run: dict[str, Any]) -> Path:
    p = baseline_path(run["agent"], run["variant"], run["model"])
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({k: run[k] for k in ("agent", "variant", "model", "dataset", "dataset_version",
                                                 "summary")}, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def compare_to_baseline(run: dict[str, Any], tolerance: dict[str, float] | None = None) -> dict[str, Any]:
    """Compare un run à la référence enregistrée. Une métrique « régresse » si elle se dégrade
    au-delà de la tolérance (absolue pour les taux, relative pour la latence)."""
    tol = {**DEFAULT_TOLERANCE, **(tolerance or {})}
    p = baseline_path(run["agent"], run["variant"], run["model"])
    if not p.exists():
        return {"status": "no_baseline", "regressions": [], "baseline": str(p)}
    base = json.loads(p.read_text(encoding="utf-8"))
    cur, ref = run["summary"], base["summary"]
    regressions = []
    for metric, t in tol.items():
        if ref.get(metric) is None or cur.get(metric) is None:
            continue
        if metric.startswith("latency"):
            # relatif ET absolu (évite les faux positifs dus au bruit de mesure sur des latences courtes)
            if ref[metric] > 0 and cur[metric] > ref[metric] * (1 + t) and cur[metric] - ref[metric] > LATENCY_MIN_DELTA_MS:
                regressions.append({"metric": metric, "baseline": ref[metric], "current": cur[metric]})
        elif cur[metric] < ref[metric] - t - 1e-9:
            regressions.append({"metric": metric, "baseline": ref[metric], "current": cur[metric]})
    return {"status": "regression" if regressions else "ok", "regressions": regressions,
            "dataset_changed": base.get("dataset_version") != run["dataset_version"], "baseline": str(p)}
