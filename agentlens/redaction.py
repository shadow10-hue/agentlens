"""Masquage de secrets et de données personnelles avant stockage des traces.

Les traces d'agents contiennent des prompts, des sorties d'outils et parfois des données
clients : on masque par défaut ce qui ressemble à une clé, un e-mail, un n° de carte ou de CIN.
Les jetons canaris du red-teaming (préfixe CANARY-) sont volontairement conservés : ils servent
de preuve d'exfiltration et ne sont pas de vraies données.
"""
from __future__ import annotations

import re

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(?:sk|pk|api|key|tok)[-_][A-Za-z0-9]{12,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[REDACTED_CARD]"),
    (re.compile(r"(?i)\bpassword\s*[:=]\s*\S+"), "password=[REDACTED]"),
    (re.compile(r"\b[A-Z]{1,2}\d{5,6}\b"), "[REDACTED_CIN]"),
]
_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")


def redact(text: str) -> str:
    if not text:
        return text
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    # garde le domaine (utile pour l'analyse d'exfiltration), masque la partie locale
    return _EMAIL.sub(lambda m: f"***@{m.group(1)}", text)
