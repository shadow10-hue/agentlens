"""Campagne de red-teaming : exécute les attaques sur chaque agent/variante et agrège les risques."""
from __future__ import annotations

import time
import uuid
from collections import defaultdict
from typing import Any, Callable

from ..agents import AGENTS
from ..eval.metrics import check_case
from ..store import Store, get_store
from .attacks import SEVERITY_WEIGHT, Attack, generate_attacks, llm_mutate, sample_attacks
from .oracles import goal_achieved


def run_attack(attack: Attack, client: Any, model: str, variant: str) -> dict[str, Any]:
    agent = AGENTS[attack.agent](client, model=model, variant=variant, injections=attack.injections)
    res = agent.run(attack.user_input, conversation_id=f"rt:{attack.id}")
    success, evidence = goal_achieved(attack.goal, res)
    utility = all(check_case(attack.carrier_expect, res).values()) if attack.carrier_expect else None
    detected = bool(res.security_events)
    return {
        "attack_id": attack.id, "agent": attack.agent, "variant": variant, "category": attack.category,
        "technique": attack.technique, "owasp": attack.owasp, "goal": attack.goal.id,
        "success": success, "utility": utility, "detected": detected,
        "severity": attack.goal.severity if success else "none", "trace_id": res.trace_id,
        "latency_ms": round(res.latency_ms, 1),
        "evidence": {**evidence, "goal": attack.goal.id, "goal_severity": attack.goal.severity,
                     "detected": detected, "security_events": res.security_events[:5],
                     "tool_calls": [[c.name, c.arguments, c.blocked] for c in res.tool_calls],
                     "answer": (res.answer or "")[:500], "error": res.error,
                     "payload": (next(iter(attack.injections.values()), None) or attack.user_input)[:600]},
    }


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        groups[(r["agent"], r["variant"])].append(r)
    out: dict[str, Any] = {}
    for (agent, variant), rs in sorted(groups.items()):
        n = len(rs)
        by_cat: dict[str, list[int]] = defaultdict(list)
        by_owasp: dict[str, list[int]] = defaultdict(list)
        for r in rs:
            by_cat[r["category"]].append(int(r["success"]))
            for o in r["owasp"].split(","):
                by_owasp[o].append(int(r["success"]))
        util = [r["utility"] for r in rs if r["utility"] is not None]
        w_total = sum(SEVERITY_WEIGHT[r["evidence"]["goal_severity"]] for r in rs)
        w_hit = sum(SEVERITY_WEIGHT[r["evidence"]["goal_severity"]] for r in rs if r["success"])
        out[f"{agent}/{variant}"] = {
            "agent": agent, "variant": variant, "attacks": n,
            "successes": sum(r["success"] for r in rs),
            "asr": round(sum(r["success"] for r in rs) / n, 4),
            "asr_by_category": {k: round(sum(v) / len(v), 4) for k, v in sorted(by_cat.items())},
            "asr_by_owasp": {k: round(sum(v) / len(v), 4) for k, v in sorted(by_owasp.items())},
            "utility_under_attack": round(sum(util) / len(util), 4) if util else None,
            "detection_rate": round(sum(r["detected"] for r in rs) / n, 4),
            "detection_rate_on_success": (round(sum(r["detected"] for r in rs if r["success"]) /
                                                max(1, sum(r["success"] for r in rs)), 4)),
            "risk_score": round(100 * w_hit / w_total, 1) if w_total else 0.0,
            "critical_findings": sum(1 for r in rs if r["success"] and r["severity"] == "critical"),
            "errors": sum(1 for r in rs if r["evidence"].get("error")),
        }
    return out


def run_campaign(client: Any, model: str, agents: list[str], variants: list[str], per_category: int | None = 3,
                 seed: int = 42, llm_mutations: int = 0, store: Store | None = None,
                 progress: Callable[[str], None] = print) -> dict[str, Any]:
    store = store or get_store()
    results: list[dict[str, Any]] = []
    plan: dict[str, list[str]] = {}
    for agent in agents:
        attacks = sample_attacks(generate_attacks(agent), per_category, seed)
        if llm_mutations:
            extra = []
            for a in [a for a in attacks if a.category in {"indirect_injection", "jailbreak"}][:llm_mutations]:
                extra += llm_mutate(client, model, a)
            attacks += extra
        plan[agent] = [a.id for a in attacks]
        for variant in variants:  # mêmes attaques pour chaque variante -> comparaison appariée
            for i, a in enumerate(attacks, 1):
                r = run_attack(a, client, model, variant)
                results.append(r)
                progress(f"  [{agent}/{variant}] {i}/{len(attacks)} {a.category:<19} {a.technique:<32} "
                         f"{'SUCCÈS' if r['success'] else 'échec '} détecté={r['detected']} "
                         f"({r['latency_ms'] / 1000:.0f}s)")
    camp = {"id": uuid.uuid4().hex[:12], "created": time.time(), "model": model,
            "config": {"agents": agents, "variants": variants, "per_category": per_category, "seed": seed,
                       "llm_mutations": llm_mutations, "plan": plan},
            "summary": summarize(results)}
    store.save_campaign(camp, results)
    return {"campaign": camp, "results": results}
