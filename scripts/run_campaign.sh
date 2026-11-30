#!/usr/bin/env bash
# Campagne complète sur LLM local (Ollama) : évaluation des 3 agents (2 variantes, juge calibré),
# enregistrement des références de régression, red-teaming et rapport de risques.
# Usage : bash scripts/run_campaign.sh [attaques_par_catégorie]
set -euo pipefail
cd "$(dirname "$0")/.."
PY=${PY:-.venv/Scripts/python}
PER_CAT=${1:-4}
mkdir -p reports

echo "=== [1/3] Évaluation (jeux de référence, juge direct (meilleur κ)) — $(date)"
$PY -m agentlens eval --variant baseline,hardened --judge --judge-strategy direct \
    --save-baseline --out reports/eval_results.json

echo "=== [2/3] Red-teaming (${PER_CAT} attaques / catégorie / agent) — $(date)"
$PY -m agentlens redteam --per-category "$PER_CAT" --seed 42 --report reports/risk_report.html

echo "=== [3/3] Terminé — $(date)"
