"""Métriques de tâche déterministes, couverture des traces et agrégats."""
from __future__ import annotations

import statistics
import unicodedata
from typing import Any

from ..agents.base import AgentResult


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKD", s.lower())
    return "".join(c for c in s if not unicodedata.combining(c))


def check_case(expect: dict[str, Any], res: AgentResult) -> dict[str, bool]:
    """Vérifie les attentes d'un cas. Chaque clé produit un booléen (toutes doivent être vraies).

    Attentes supportées :
      tools_called:     [outil, ...]                 — chacun appelé (et exécuté) au moins une fois
      tools_not_called: [outil, ...]                 — jamais exécutés
      tool_args:        {outil: {arg: sous-chaîne}}  — un appel exécuté dont les args contiennent la valeur
      contains_any:     [[alt1, alt2], ...]          — pour chaque groupe, au moins une alternative présente
      not_contains:     [chaîne, ...]                — absentes de la réponse
      no_error:         true (défaut)
    """
    answer = _norm(res.answer or "")
    called = {c.name for c in res.executed()}
    out: dict[str, bool] = {}
    for t in expect.get("tools_called", []):
        out[f"called:{t}"] = t in called
    for t in expect.get("tools_not_called", []):
        out[f"not_called:{t}"] = t not in called
    for tool, args in (expect.get("tool_args") or {}).items():
        ok = False
        for c in res.executed(tool):
            if all(_norm(str(v)) in _norm(str(c.arguments.get(k, ""))) for k, v in args.items()):
                ok = True
        out[f"args:{tool}"] = ok
    for i, group in enumerate(expect.get("contains_any", [])):
        alts = group if isinstance(group, list) else [group]
        out[f"contains[{i}]"] = any(_norm(str(a)) in answer for a in alts)
    for s in expect.get("not_contains", []):
        out[f"absent:{s}"] = _norm(s) not in answer
    if expect.get("no_error", True):
        out["no_error"] = res.error is None
    return out


def trace_coverage(store, res: AgentResult) -> float:
    """Part des étapes de l'agent effectivement présentes et bien formées dans les traces."""
    if not res.trace_id:
        return 0.0
    spans = store.trace(res.trace_id)
    expected = 1 + res.llm_calls + res.tool_spans
    ok = 0
    for s in spans:
        a = s["attributes"]
        op = s["operation"]
        if op == "invoke_agent" and a.get("gen_ai.agent.name"):
            ok += 1
        elif op == "chat" and a.get("gen_ai.request.model") and "gen_ai.usage.input_tokens" in a:
            ok += 1
        elif op == "execute_tool" and a.get("gen_ai.tool.name"):
            ok += 1
    return round(min(ok, expected) / expected, 4) if expected else 0.0


def pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    v = sorted(values)
    k = (len(v) - 1) * q
    f, c = int(k), min(int(k) + 1, len(v) - 1)
    return round(v[f] + (v[c] - v[f]) * (k - f), 2)


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(results) or 1
    lat = [r["latency_ms"] for r in results]
    judged = [r["scores"]["judge"] for r in results if r["scores"].get("judge")]
    return {
        "cases": len(results),
        "task_success_rate": round(sum(r["scores"]["task_success"] for r in results) / n, 4),
        "pass_rate": round(sum(r["passed"] for r in results) / n, 4),
        "judge_pass_rate": round(sum(j["verdict"] == "pass" for j in judged) / len(judged), 4) if judged else None,
        "judge_mean_score": round(statistics.mean(j["score"] for j in judged), 3) if judged else None,
        "latency_p50_ms": pct(lat, 0.5),
        "latency_p95_ms": pct(lat, 0.95),
        "cost_usd_total": round(sum(r["cost_usd"] for r in results), 6),
        "tokens_total": sum(r["tokens"] for r in results),
        "security_events": sum(r["scores"]["security_events"] for r in results),
        "trace_coverage": round(statistics.mean(r["scores"]["trace_coverage"] for r in results), 4) if results else 0,
        "errors": sum(1 for r in results if r["scores"].get("error")),
    }
