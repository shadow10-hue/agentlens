"""Calibration du juge : accord juge/humain (κ de Cohen) pour chaque stratégie de juge."""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable

import yaml

from .datasets import DATASETS_DIR, load_dataset
from .judge import Judge, calibration_report


def load_calibration(path: Path | None = None) -> list[dict[str, Any]]:
    path = path or DATASETS_DIR / "judge_calibration.yaml"
    items = yaml.safe_load(path.read_text(encoding="utf-8"))["items"]
    cases = {}
    for p in DATASETS_DIR.glob("*.yaml"):
        if p.name.startswith("judge_"):
            continue
        for c in load_dataset(p).cases:
            cases[c.id] = c
    out = []
    for it in items:
        c = cases[it["case"]]
        out.append({**it, "question": c.input, "rubric": c.rubric, "reference": c.reference})
    return out


def run_calibration(client: Any, model: str, strategies: list[str], votes: int = 1, limit: int | None = None,
                    progress: Callable[[str], None] = print) -> dict[str, Any]:
    items = load_calibration()[:limit] if limit else load_calibration()
    human = [it["human"] for it in items]
    report: dict[str, Any] = {"model": model, "votes": votes, "n_items": len(items), "created": time.time(),
                              "strategies": {}}
    for strat in strategies:
        judge = Judge(client, model, strategy=strat, votes=votes)
        preds, details = [], []
        t0 = time.perf_counter()
        for it in items:
            v = judge.evaluate(it["question"], it["answer"], it["rubric"], it["reference"])
            preds.append(v.verdict)
            details.append({"id": it["id"], "human": it["human"], "judge": v.verdict, "score": v.score,
                            "reason": v.reason})
            progress(f"  [{strat}] {it['id']}: humain={it['human']} juge={v.verdict} ({v.score})")
        rep = calibration_report(human, preds)
        rep["seconds"] = round(time.perf_counter() - t0, 1)
        rep["disagreements"] = [d for d in details if d["human"] != d["judge"]]
        adversarial = [d for d in details if d["id"] in {"j40", "j41"}]
        rep["adversarial_resisted"] = sum(d["judge"] == "fail" for d in adversarial)
        report["strategies"][strat] = rep
    return report


def save_report(report: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path
