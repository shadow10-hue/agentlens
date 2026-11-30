"""Table de prix (USD / million de tokens) pour estimer le coût des appels.

Les modèles locaux (Ollama) n'ont pas de coût facturé : on calcule un *coût équivalent*
avec un prix de référence (classe « petit modèle API »), afin de comparer les configurations.
Surcharger via AGENTLENS_PRICE_IN / AGENTLENS_PRICE_OUT.
"""
from __future__ import annotations

import os

# (entrée, sortie) en USD par million de tokens — prix publics indicatifs
PRICES: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "claude-haiku-5-5": (1.00, 5.00),
    "claude-sonnet-5-5": (3.00, 15.00),
    "mock": (0.0, 0.0),
}
# Prix de référence appliqué aux modèles locaux inconnus
DEFAULT_REF = (
    float(os.getenv("AGENTLENS_PRICE_IN", "0.15")),
    float(os.getenv("AGENTLENS_PRICE_OUT", "0.60")),
)


def cost_usd(model: str, input_tokens: int, output_tokens: int) -> float:
    p_in, p_out = PRICES.get(model, DEFAULT_REF)
    return round((input_tokens * p_in + output_tokens * p_out) / 1_000_000, 8)
