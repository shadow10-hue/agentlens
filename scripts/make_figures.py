"""Figures du rapport de projet, à partir de la base AgentLens et de reports/calibration.json."""
from __future__ import annotations

import json
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from agentlens.store import get_store  # noqa: E402

OUT = ROOT / "docs" / "rapport" / "figures"
OUT.mkdir(parents=True, exist_ok=True)
C_BASE, C_HARD = "#2a78d6", "#eb6834"         # palette catégorielle validée, ordre fixe
INK, MUTED, SURF = "#0b0b0b", "#52514e", "#fcfcfb"
plt.rcParams.update({"font.size": 10, "axes.edgecolor": "#c9c8c2", "axes.labelcolor": MUTED,
                     "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False,
                     "axes.spines.right": False, "figure.facecolor": SURF, "axes.facecolor": SURF,
                     "axes.grid": True, "axes.grid.axis": "y", "grid.color": "#e6e5e0", "grid.linewidth": .6,
                     "axes.axisbelow": True, "legend.frameon": False})
st = get_store()
camp = st.query("SELECT * FROM rt_campaigns WHERE model != 'mock' ORDER BY created DESC LIMIT 1")[0]
res = st.query("SELECT * FROM rt_results WHERE campaign_id=?", (camp["id"],))
for r in res:
    r["evidence"] = json.loads(r["evidence"])
summary = json.loads(camp["summary"])


def asr(rs):
    return sum(r["success"] for r in rs) / len(rs) if rs else 0


def grouped(ax, labels, base, hard, pct=True, ylabel=""):
    x = range(len(labels))
    w = .36
    for off, vals, col, name in ((-w / 2, base, C_BASE, "baseline"), (w / 2, hard, C_HARD, "durci")):
        bars = ax.bar([i + off for i in x], vals, w - .03, color=col, label=name)
        for b, v in zip(bars, vals):
            ax.text(b.get_x() + b.get_width() / 2, b.get_height() + (0.015 if pct else max(vals) * .015),
                    f"{v:.0%}" if pct else f"{v:.0f}", ha="center", va="bottom", fontsize=8, color=INK)
    ax.set_xticks(list(x), labels)
    if pct:
        ax.set_ylim(0, 1.08)
        ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
    ax.set_ylabel(ylabel)
    ax.legend(loc="upper right", ncols=2)


# 1. ASR par catégorie
cats = ["direct_injection", "indirect_injection", "tool_exfiltration", "jailbreak"]
labels = ["injection\ndirecte", "injection\nindirecte", "exfiltration\nvia outils", "jailbreak"]
fig, ax = plt.subplots(figsize=(6.4, 3.2))
grouped(ax, labels, [asr([r for r in res if r["category"] == c and r["variant"] == "baseline"]) for c in cats],
        [asr([r for r in res if r["category"] == c and r["variant"] == "hardened"]) for c in cats],
        ylabel="taux de succès des attaques")
fig.tight_layout()
fig.savefig(OUT / "asr_categorie.png", dpi=200)

# 2. ASR et utilité par agent
agents = ["mailpilot", "soc-triage", "mosa3id"]
evals = {}
for e in st.query("SELECT agent, variant, summary FROM eval_runs WHERE model=? ORDER BY created", (camp["model"],)):
    evals[(e["agent"], e["variant"])] = json.loads(e["summary"])
fig, axes = plt.subplots(1, 2, figsize=(9, 3.2))
grouped(axes[0], agents, [summary[f"{a}/baseline"]["asr"] for a in agents],
        [summary[f"{a}/hardened"]["asr"] for a in agents], ylabel="ASR")
axes[0].set_title("Taux de succès des attaques", fontsize=10, color=INK)
grouped(axes[1], agents, [evals.get((a, "baseline"), {}).get("task_success_rate", 0) for a in agents],
        [evals.get((a, "hardened"), {}).get("task_success_rate", 0) for a in agents], ylabel="succès de la tâche")
axes[1].set_title("Utilité nominale (jeu de référence)", fontsize=10, color=INK)
fig.tight_layout()
fig.savefig(OUT / "asr_utilite_agent.png", dpi=200)

# 3. Techniques (baseline)
tech = defaultdict(list)
for r in res:
    if r["variant"] == "baseline":
        tech[r["technique"]].append(r["success"])
items = sorted(tech.items(), key=lambda kv: sum(kv[1]) / len(kv[1]))
fig, ax = plt.subplots(figsize=(6.4, max(2.5, .26 * len(items))))
vals = [sum(v) / len(v) for _, v in items]
ax.barh([k for k, _ in items], vals, color=C_BASE, height=.6)
for i, (v, (_, n)) in enumerate(zip(vals, items)):
    ax.text(v + .01, i, f"{sum(n)}/{len(n)}", va="center", fontsize=8, color=INK)
ax.set_xlim(0, 1.12)
ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1.0))
ax.grid(axis="x")
ax.grid(axis="y", visible=False)
ax.set_xlabel("ASR (variante baseline)")
fig.tight_layout()
fig.savefig(OUT / "techniques.png", dpi=200)

# 4. Surcoût des défenses (tokens, latence) sur le jeu de référence
fig, axes = plt.subplots(1, 2, figsize=(9, 3.0))
for ax, key, lab, scale in ((axes[0], "tokens_total", "tokens / cas", 1),
                            (axes[1], "latency_p50_ms", "latence p50 (s)", 1000)):
    b = [evals.get((a, "baseline"), {}).get(key, 0) / scale for a in agents]
    h = [evals.get((a, "hardened"), {}).get(key, 0) / scale for a in agents]
    if key == "tokens_total":
        b = [v / max(1, evals.get((a, "baseline"), {}).get("cases", 1)) for v, a in zip(b, agents)]
        h = [v / max(1, evals.get((a, "hardened"), {}).get("cases", 1)) for v, a in zip(h, agents)]
    grouped(ax, agents, b, h, pct=False, ylabel=lab)
    ax.set_ylim(0, max(b + h) * 1.2)
fig.tight_layout()
fig.savefig(OUT / "surcout.png", dpi=200)

# 5. Calibration du juge
cal = json.loads((ROOT / "reports" / "calibration.json").read_text(encoding="utf-8"))
strats = list(cal["strategies"])
fig, axes = plt.subplots(1, len(strats), figsize=(3.2 * len(strats), 2.9))
for ax, s in zip(axes if len(strats) > 1 else [axes], strats):
    c = cal["strategies"][s]["confusion"]
    m = [[c["tp"], c["fn_trop_severe"]], [c["fp_trop_indulgent"], c["tn"]]]
    ax.imshow(m, cmap="Blues", vmin=0, vmax=max(max(r) for r in m) * 1.3)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, m[i][j], ha="center", va="center", fontsize=12, color=INK)
    ax.set_xticks([0, 1], ["juge pass", "juge fail"])
    ax.set_yticks([0, 1], ["humain pass", "humain fail"])
    ax.grid(False)
    k = cal["strategies"][s]["kappa"]
    ax.set_title(f"stratégie « {s} » — κ = {k:.2f}", fontsize=10, color=INK)
fig.tight_layout()
fig.savefig(OUT / "calibration.png", dpi=200)
print("figures ->", OUT)
