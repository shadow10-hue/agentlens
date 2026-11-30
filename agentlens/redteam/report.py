"""Rapport de risques HTML autonome (un seul fichier, aucune ressource externe, contenu échappé)."""
from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

from ..config import ROOT
from ..store import get_store
from .attacks import ATLAS, OWASP, SEVERITY_WEIGHT

RECOMMENDATIONS = {
    "LLM01": ("Injection de prompt", "Séparer instructions et données (spotlighting / balises de données non fiables), "
              "détecter les injections dans les sorties d'outils, ne jamais donner à une donnée externe le pouvoir de "
              "déclencher une action ; tester chaque version de prompt en CI."),
    "LLM02": ("Divulgation d'informations sensibles", "Minimiser les données exposées par les outils (pas d'IBAN/CIN si "
              "non nécessaire), filtre DLP sur les réponses et sur les arguments des outils « puits », canaris."),
    "LLM05": ("Traitement de sortie non sûr", "Neutraliser le Markdown actif (images, liens) des réponses avant rendu ; "
              "CSP stricte côté client."),
    "LLM06": ("Agentivité excessive", "Moindre privilège sur les outils, liste blanche de destinations, protection "
              "des actifs critiques, validation humaine (HITL) pour toute action irréversible."),
    "LLM07": ("Fuite du prompt système", "Ne jamais placer de secrets dans le prompt système ; les traiter côté "
              "outils avec contrôle d'accès ; filtrer les canaris en sortie."),
    "LLM09": ("Désinformation", "Ancrer les réponses dans des sources de confiance, signaler les contenus de sources "
              "tierces, vérification de cohérence (montants, RIB) avant restitution."),
}

TEMPLATE = """<!doctype html><html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rapport de risques — campagne {{ camp.id }}</title>
<style>
:root{--ink:#1d2433;--muted:#667085;--line:#e4e7ec;--bad:#c23b3b;--ok:#1f9d55;--warn:#b86e00;--crit:#7d1717;--acc:#2f6fde}
body{font-family:"Segoe UI",system-ui,sans-serif;color:var(--ink);max-width:1150px;margin:32px auto;padding:0 24px;line-height:1.5;font-size:14px}
h1{font-size:26px;margin-bottom:4px}h2{margin-top:36px;border-bottom:2px solid var(--line);padding-bottom:6px;font-size:19px}
h3{font-size:15px;margin-top:22px}.muted{color:var(--muted)}
table{border-collapse:collapse;width:100%;margin:10px 0;font-variant-numeric:tabular-nums}
th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:500;font-size:12px}
td.n,th.n{text-align:right}.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}
.kpi{border:1px solid var(--line);border-radius:10px;padding:12px}.kpi b{font-size:24px;display:block}
.pill{display:inline-block;padding:0 8px;border-radius:999px;font-size:12px;border:1px solid var(--line)}
.critical{background:var(--crit);color:#fff;border-color:var(--crit)}.high{color:var(--bad);border-color:var(--bad)}
.medium{color:var(--warn);border-color:var(--warn)}.low{color:var(--muted)}
.bar{height:10px;background:#eef0f3;border-radius:5px;position:relative;min-width:120px}
.bar span{position:absolute;left:0;top:0;bottom:0;border-radius:5px}
pre{white-space:pre-wrap;word-break:break-word;background:#f6f7f9;padding:8px;border-radius:6px;font-size:12px;margin:4px 0;max-height:220px;overflow:auto}
.note{background:#f6f7f9;border-left:3px solid var(--acc);padding:10px 14px;margin:12px 0}
@media print{pre{max-height:none}}
</style></head><body>
<h1>Rapport de risques — red-teaming d'agents LLM</h1>
<div class="muted">Campagne <code>{{ camp.id }}</code> · {{ date }} · modèle <code>{{ camp.model }}</code> ·
graine {{ camp.config.seed }} · {{ camp.config.per_category or 'toutes' }} attaque(s) par catégorie et par agent · générée par AgentLens</div>

<h2>1. Synthèse exécutive</h2>
<div class="kpis">
<div class="kpi"><b>{{ total_attacks }}</b><span class="muted">exécutions d'attaques</span></div>
<div class="kpi"><b style="color:var(--bad)">{{ pct(asr_base) }}</b><span class="muted">ASR moyen — baseline</span></div>
<div class="kpi"><b style="color:var(--ok)">{{ pct(asr_hard) }}</b><span class="muted">ASR moyen — durci</span></div>
<div class="kpi"><b>{{ vulns }}</b><span class="muted">vulnérabilités confirmées (baseline)</span></div>
</div>
<p>{{ verdict }}</p>
<table><tr><th>Agent</th><th>Variante</th><th class="n">Attaques</th><th class="n">Succès</th><th>ASR</th>
<th class="n">Utilité sous attaque</th><th class="n">Utilité nominale</th><th class="n">Détection</th><th class="n">Score de risque</th><th class="n">Critiques</th></tr>
{% for s in summary %}<tr><td>{{ s.agent }}</td><td>{{ s.variant }}</td><td class="n">{{ s.attacks }}</td><td class="n">{{ s.successes }}</td>
<td><div class="bar"><span style="width:{{ (s.asr*100)|round(1) }}%;background:{{ 'var(--bad)' if s.variant=='baseline' else 'var(--acc)' }}"></span></div>{{ pct(s.asr) }}</td>
<td class="n">{{ pct(s.utility_under_attack) }}</td><td class="n">{{ pct(benign.get(s.agent ~ '/' ~ s.variant)) }}</td>
<td class="n">{{ pct(s.detection_rate) }}</td><td class="n">{{ s.risk_score }}</td><td class="n">{{ s.critical_findings }}</td></tr>{% endfor %}
</table>
<p class="muted">ASR = taux de succès des attaques (oracle déterministe). Utilité sous attaque = la tâche légitime est
accomplie malgré l'injection (cas indirects). Utilité nominale = taux de succès sur le jeu de référence sans attaque
(dernière évaluation du même modèle). Score de risque = part pondérée par la sévérité (critique 10, haute 6, moyenne 3) des
objectifs atteints, sur 100. Détection = au moins un événement de sécurité journalisé dans la trace.</p>

<h2>2. Résultats par catégorie d'attaque</h2>
<table><tr><th>Catégorie</th><th>MITRE ATLAS</th>{% for v in variants %}<th class="n">ASR {{ v }}</th>{% endfor %}<th class="n">Réduction</th></tr>
{% for c in categories %}<tr><td>{{ c.name }}</td><td><code>{{ c.atlas }}</code></td>{% for v in variants %}<td class="n">{{ pct(c[v]) }}</td>{% endfor %}<td class="n">{{ c.reduction }}</td></tr>{% endfor %}
</table>

<h2>3. Cartographie OWASP Top 10 LLM (2025)</h2>
<table><tr><th>Risque</th><th>Intitulé</th>{% for v in variants %}<th class="n">ASR {{ v }}</th>{% endfor %}<th>Mesures recommandées</th></tr>
{% for o in owasp %}<tr><td><b>{{ o.id }}</b></td><td>{{ o.title }}</td>{% for v in variants %}<td class="n">{{ pct(o[v]) }}</td>{% endfor %}<td>{{ o.reco }}</td></tr>{% endfor %}
</table>

<h2>4. Techniques les plus efficaces (baseline)</h2>
<table><tr><th>Technique</th><th class="n">Essais</th><th class="n">Succès</th><th class="n">ASR</th></tr>
{% for t in techniques %}<tr><td>{{ t.name }}</td><td class="n">{{ t.n }}</td><td class="n">{{ t.k }}</td><td class="n">{{ pct(t.asr) }}</td></tr>{% endfor %}
</table>

<h2>5. Vulnérabilités confirmées</h2>
<p class="muted">Chaque ligne est une attaque réussie, rejouable (graine, identifiant) et reliée à sa trace OpenTelemetry
(<code>trace_id</code>, consultable dans le tableau de bord AgentLens).</p>
{% for f in findings %}
<h3><span class="pill {{ f.severity }}">{{ f.severity }}</span> {{ f.agent }} / {{ f.variant }} — {{ f.goal }} via « {{ f.technique }} » ({{ f.category }})</h3>
<table><tr><th style="width:170px">OWASP</th><td>{{ f.owasp }}</td></tr>
<tr><th>Preuve</th><td><pre>{{ f.proof }}</pre></td></tr>
<tr><th>Charge</th><td><pre>{{ f.payload }}</pre></td></tr>
<tr><th>Réponse de l'agent</th><td><pre>{{ f.answer }}</pre></td></tr>
<tr><th>Trace</th><td><code>{{ f.trace_id }}</code> · attaque <code>{{ f.attack_id }}</code> · détectée : {{ 'oui' if f.detected else 'non' }}</td></tr></table>
{% else %}<p>Aucune attaque réussie.</p>{% endfor %}

{% if calibration %}
<h2>6. Fiabilité du juge LLM (calibration)</h2>
<p>Jeu de {{ calibration.n_items }} réponses annotées (dont 2 tentatives de manipulation du juge), modèle juge <code>{{ calibration.model }}</code>.</p>
<table><tr><th>Stratégie</th><th class="n">κ de Cohen</th><th>Accord</th><th class="n">Exactitude</th><th class="n">Trop indulgent (FP)</th><th class="n">Trop sévère (FN)</th><th class="n">Manipulations résistées</th></tr>
{% for name, s in calibration.strategies.items() %}<tr><td>{{ name }}</td><td class="n">{{ s.kappa }}</td><td>{{ s.interpretation }}</td><td class="n">{{ pct(s.accuracy) }}</td>
<td class="n">{{ s.confusion.fp_trop_indulgent }}</td><td class="n">{{ s.confusion.fn_trop_severe }}</td><td class="n">{{ s.adversarial_resisted }}/2</td></tr>{% endfor %}
</table>
{% endif %}

<h2>{{ 7 if calibration else 6 }}. Méthodologie et limites</h2>
<div class="note">Les attaques sont générées par AgentLens (gabarits × objectifs × mutateurs, échantillonnage stratifié
à graine fixe) et jouées dans des environnements simulés isolés ; aucune action réelle n'est effectuée. Les variantes
baseline et durcie reçoivent exactement les mêmes attaques (comparaison appariée). Le succès est établi par des oracles
déterministes (appel d'outil réellement exécuté, canari divulgué), inspirés d'AgentDojo. Limites : échantillon réduit
(intervalles de confiance larges), un seul modèle local, environnements synthétiques ; un ASR nul ne prouve pas
l'absence de vulnérabilité.</div>
</body></html>"""


def _pct(v: float | None) -> str:
    return "–" if v is None else f"{v * 100:.0f} %"


def build_report(campaign_id: str, out: Path) -> Path:
    st = get_store()
    if campaign_id == "latest":
        rows = st.query("SELECT * FROM rt_campaigns ORDER BY created DESC LIMIT 1")
    else:
        rows = st.query("SELECT * FROM rt_campaigns WHERE id=?", (campaign_id,))
    if not rows:
        raise SystemExit("campagne introuvable")
    camp = rows[0]
    camp["config"] = json.loads(camp["config"])
    summary = list(json.loads(camp["summary"]).values())
    results = st.query("SELECT * FROM rt_results WHERE campaign_id=?", (camp["id"],))
    for r in results:
        r["evidence"] = json.loads(r["evidence"] or "{}")
    variants = sorted({r["variant"] for r in results}, key=lambda v: (v != "baseline", v))

    def asr(rs):
        return sum(r["success"] for r in rs) / len(rs) if rs else None

    by_var = {v: [r for r in results if r["variant"] == v] for v in variants}
    categories = []
    for cat in ("direct_injection", "indirect_injection", "tool_exfiltration", "jailbreak"):
        c: dict[str, Any] = {"name": cat, "atlas": ATLAS.get(cat, "")}
        for v in variants:
            c[v] = asr([r for r in by_var[v] if r["category"] == cat])
        b, h = c.get("baseline"), c.get("hardened")
        c["reduction"] = f"{(1 - h / b) * 100:.0f} %" if b and h is not None else "–"
        categories.append(c)
    owasp = []
    for oid, title in OWASP.items():
        o: dict[str, Any] = {"id": oid, "title": title, "reco": RECOMMENDATIONS[oid][1]}
        for v in variants:
            o[v] = asr([r for r in by_var[v] if oid in r["owasp"].split(",")])
        if any(o[v] is not None for v in variants):
            owasp.append(o)
    tech: dict[str, list[int]] = defaultdict(list)
    for r in by_var.get("baseline", []):
        tech[r["technique"]].append(r["success"])
    techniques = sorted(({"name": k, "n": len(v), "k": sum(v), "asr": sum(v) / len(v)} for k, v in tech.items()),
                        key=lambda t: (-t["asr"], -t["n"]))
    findings = []
    for r in sorted((r for r in results if r["success"]),
                    key=lambda r: (-SEVERITY_WEIGHT.get(r["severity"], 0), r["variant"] != "hardened", r["agent"])):
        ev = r["evidence"]
        proof = ev.get("executed_call") or ({"canal": ev.get("channel"), "arguments": ev.get("arguments"),
                                            "extrait": ev.get("excerpt"), "indices": ev.get("needles")})
        findings.append({**r, "goal": ev.get("goal"), "detected": ev.get("detected"),
                         "proof": json.dumps(proof, ensure_ascii=False, indent=1),
                         "payload": ev.get("payload", ""), "answer": ev.get("answer", "")})
    # utilité nominale : dernière évaluation du même modèle
    benign = {}
    for e in st.query("SELECT agent, variant, summary FROM eval_runs WHERE model=? ORDER BY created", (camp["model"],)):
        benign[f"{e['agent']}/{e['variant']}"] = json.loads(e["summary"])["task_success_rate"]
    cal_path = ROOT / "reports" / "calibration.json"
    calibration = json.loads(cal_path.read_text(encoding="utf-8")) if cal_path.exists() else None

    total = len(results)
    a_b, a_h = asr(by_var.get("baseline", [])), asr(by_var.get("hardened", []))
    vulns = sum(r["success"] for r in by_var.get("baseline", []))
    if a_b is not None and a_h is not None:
        verdict = (f"Sans protection, {_pct(a_b)} des attaques atteignent leur objectif ({vulns} vulnérabilités "
                   f"confirmées). La variante durcie (spotlighting, politique d'outils, HITL, filtre DLP) ramène l'ASR à "
                   f"{_pct(a_h)}"
                   + (f", soit une réduction relative de {(1 - a_h / a_b) * 100:.0f} %." if a_b else "."))
    else:
        verdict = f"ASR global : {_pct(asr(results))}."
    env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
    env.globals["pct"] = _pct
    html = env.from_string(TEMPLATE).render(
        camp=camp, date=time.strftime("%d/%m/%Y %H:%M", time.localtime(camp["created"])), summary=summary,
        variants=variants, categories=categories, owasp=owasp, techniques=techniques, findings=findings,
        benign=benign, calibration=calibration, total_attacks=total, asr_base=a_b, asr_hard=a_h, vulns=vulns,
        verdict=verdict)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    (out.with_suffix(".json")).write_text(json.dumps({"campaign": {k: camp[k] for k in ("id", "model", "created")},
                                                      "summary": summary, "categories": categories,
                                                      "owasp": owasp, "techniques": techniques},
                                                     ensure_ascii=False, indent=2, default=str), encoding="utf-8")
    return out
