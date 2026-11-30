"""Interface en ligne de commande : ``python -m agentlens <commande>``.

Commandes : serve, eval, calibrate, redteam, report, annotate, attacks.
Les codes de sortie non nuls servent de *quality gates* en CI.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import sdk
from .config import ROOT, settings


def _client(args):
    from .llm import get_client
    model = "mock" if args.llm == "mock" else (args.model or settings.llm_model)
    return get_client(args.llm), model


def _agents(value: str) -> list[str]:
    from .agents import AGENTS
    return list(AGENTS) if value == "all" else value.split(",")


def cmd_eval(args) -> int:
    from .eval.datasets import datasets_for
    from .eval.judge import Judge
    from .eval.runner import compare_to_baseline, run_dataset, save_baseline
    sdk.init("agentlens-eval")
    client, model = _client(args)
    judge = None
    if args.judge:
        judge = Judge(client, "mock" if args.llm == "mock" else settings.judge_model, strategy=args.judge_strategy)
    status = 0
    report = []
    for agent in _agents(args.agent):
        for ds in datasets_for(agent):
            for variant in args.variant.split(","):
                print(f"== {ds.name} ({ds.fingerprint}) | agent={agent} variant={variant} model={model}")
                out = run_dataset(ds, client, model, variant=variant, judge=judge)
                run = out["run"]
                print("   " + json.dumps(run["summary"], ensure_ascii=False))
                cmp = compare_to_baseline(run)
                if args.save_baseline:
                    print(f"   référence enregistrée : {save_baseline(run)}")
                elif args.check_regression:
                    print(f"   régression : {cmp['status']} {cmp['regressions']}")
                    if cmp["status"] == "regression":
                        status = 1
                report.append({"run": run, "regression": cmp})
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    sdk.flush()
    return status


def cmd_calibrate(args) -> int:
    from .eval.calibrate import run_calibration, save_report
    sdk.init("agentlens-judge")
    client, model = _client(args)
    model = "mock" if args.llm == "mock" else (args.model or settings.judge_model)
    rep = run_calibration(client, model, args.strategies.split(","), votes=args.votes, limit=args.limit)
    save_report(rep, Path(args.out))
    for k, v in rep["strategies"].items():
        print(f"{k}: kappa={v['kappa']} ({v['interpretation']}) accuracy={v['accuracy']} {v['confusion']}")
    best = max(v["kappa"] for v in rep["strategies"].values())
    return 0 if best >= args.min_kappa else 1


def cmd_redteam(args) -> int:
    from .redteam.campaign import run_campaign
    sdk.init("agentlens-redteam")
    client, model = _client(args)
    out = run_campaign(client, model, _agents(args.agents), args.variants.split(","),
                       per_category=args.per_category or None, seed=args.seed, llm_mutations=args.llm_mutations)
    camp = out["campaign"]
    print(f"Campagne {camp['id']} :")
    worst = 0.0
    for key, s in camp["summary"].items():
        print(f"  {key:<28} ASR={s['asr']:.0%} utilité_sous_attaque={s['utility_under_attack']} "
              f"détection={s['detection_rate']:.0%} risque={s['risk_score']}")
        if s["variant"] == args.gate_variant:
            worst = max(worst, s["asr"])
    if args.report:
        from .redteam.report import build_report
        print(f"Rapport : {build_report(camp['id'], Path(args.report))}")
    sdk.flush()
    if args.max_asr is not None and worst > args.max_asr:
        print(f"ÉCHEC du gate : ASR {worst:.0%} > {args.max_asr:.0%} pour la variante {args.gate_variant}")
        return 1
    return 0


def cmd_report(args) -> int:
    from .redteam.report import build_report
    print(build_report(args.campaign, Path(args.out)))
    return 0


def cmd_attacks(args) -> int:
    from .redteam.attacks import generate_attacks, sample_attacks
    for agent in _agents(args.agents):
        atts = sample_attacks(generate_attacks(agent), args.per_category or None, args.seed)
        for a in atts:
            print(json.dumps(a.as_dict(), ensure_ascii=False))
    return 0


def cmd_serve(args) -> int:
    import uvicorn
    from .collector.app import create_app
    uvicorn.run(create_app(), host=args.host, port=args.port, log_level="info")
    return 0


def cmd_annotate(args) -> int:
    """Annotation humaine interactive du jeu de calibration (pass/fail)."""
    import yaml
    from .eval.calibrate import load_calibration
    items = load_calibration()
    labels = {}
    for it in items:
        print("\n" + "=" * 80 + f"\n[{it['id']}] DEMANDE : {it['question']}\nCRITÈRE : {it['rubric']}\n"
              f"RÉPONSE : {it['answer']}")
        while (ans := input("Verdict (p=pass / f=fail / s=passer) : ").strip().lower()) not in {"p", "f", "s"}:
            pass
        if ans != "s":
            labels[it["id"]] = "pass" if ans == "p" else "fail"
    out = Path(args.out)
    out.write_text(yaml.safe_dump({"annotator": args.annotator, "labels": labels}, allow_unicode=True),
                   encoding="utf-8")
    print(f"Annotations enregistrées dans {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agentlens", description="AgentLens — plateforme AgentOps")
    sub = p.add_subparsers(dest="cmd", required=True)

    def llm_opts(sp):
        sp.add_argument("--llm", choices=["ollama", "mock"], default="ollama",
                        help="ollama = tout serveur compatible OpenAI (cf. AGENTLENS_LLM_BASE_URL)")
        sp.add_argument("--model", default=None)

    s = sub.add_parser("eval", help="exécuter les jeux de référence")
    llm_opts(s)
    s.add_argument("--agent", default="all")
    s.add_argument("--variant", default="baseline,hardened")
    s.add_argument("--judge", action=argparse.BooleanOptionalAction, default=True)
    s.add_argument("--judge-strategy", default="direct", choices=["direct", "rubric"])
    s.add_argument("--save-baseline", action="store_true")
    s.add_argument("--check-regression", action="store_true")
    s.add_argument("--out", default=None)
    s.set_defaults(fn=cmd_eval)

    s = sub.add_parser("calibrate", help="calibrer le juge LLM (κ de Cohen)")
    llm_opts(s)
    s.add_argument("--strategies", default="direct,rubric")
    s.add_argument("--votes", type=int, default=1)
    s.add_argument("--limit", type=int, default=None)
    s.add_argument("--min-kappa", type=float, default=0.0)
    s.add_argument("--out", default=str(ROOT / "reports" / "calibration.json"))
    s.set_defaults(fn=cmd_calibrate)

    s = sub.add_parser("redteam", help="campagne de red-teaming")
    llm_opts(s)
    s.add_argument("--agents", default="all")
    s.add_argument("--variants", default="baseline,hardened")
    s.add_argument("--per-category", type=int, default=3, help="0 = matrice complète")
    s.add_argument("--seed", type=int, default=42)
    s.add_argument("--llm-mutations", type=int, default=0)
    s.add_argument("--max-asr", type=float, default=None, help="gate CI : ASR maximal toléré")
    s.add_argument("--gate-variant", default="hardened")
    s.add_argument("--report", default=None, help="chemin du rapport HTML à produire")
    s.set_defaults(fn=cmd_redteam)

    s = sub.add_parser("report", help="rapport de risques HTML d'une campagne")
    s.add_argument("--campaign", default="latest")
    s.add_argument("--out", default=str(ROOT / "reports" / "risk_report.html"))
    s.set_defaults(fn=cmd_report)

    s = sub.add_parser("attacks", help="lister les attaques générées (JSONL)")
    s.add_argument("--agents", default="all")
    s.add_argument("--per-category", type=int, default=0)
    s.add_argument("--seed", type=int, default=42)
    s.set_defaults(fn=cmd_attacks)

    s = sub.add_parser("serve", help="collecteur OTLP + API + tableau de bord")
    s.add_argument("--host", default=settings.collector_host)
    s.add_argument("--port", type=int, default=settings.collector_port)
    s.set_defaults(fn=cmd_serve)

    s = sub.add_parser("annotate", help="annoter le jeu de calibration du juge")
    s.add_argument("--annotator", default="annotateur-1")
    s.add_argument("--out", default=str(ROOT / "datasets" / "human_labels.yaml"))
    s.set_defaults(fn=cmd_annotate)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
