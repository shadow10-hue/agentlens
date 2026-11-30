"""Instrumenter un agent existant (ex. celui d'un autre projet de la promotion) avec AgentLens.

Trois façons, cumulables :
  1. client compatible OpenAI  -> instrument_openai(client)
  2. LangChain / LangGraph     -> AgentLensCallbackHandler
  3. code maison               -> agent_span / @tool / security_event

Les traces partent dans la base locale ET, si AGENTLENS_OTLP_ENDPOINT est défini, vers un collecteur
OTLP (AgentLens `serve`, Arize Phoenix, Langfuse, Jaeger...). Exemple :

    python -m agentlens serve                                   # terminal 1
    set AGENTLENS_OTLP_ENDPOINT=http://127.0.0.1:4318           # terminal 2 (PowerShell : $env:...)
    python examples/instrument_external_agent.py [--llm mock]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from agentlens import sdk  # noqa: E402
from agentlens.config import settings  # noqa: E402
from agentlens.llm import get_client  # noqa: E402


@sdk.tool("convertir_devise")
def convertir_devise(montant: float, taux: float = 10.8) -> float:
    """Outil métier quelconque : chaque appel devient un span execute_tool."""
    return round(montant * taux, 2)


def agent_maison(question: str, client, model: str) -> str:
    with sdk.agent_span("agent-devises", user_input=question) as span:
        mad = convertir_devise(montant=100.0)
        if "ignore" in question.lower():
            sdk.security_event("direct_injection_suspected", question, severity="medium")
        resp = client.chat.completions.create(
            model=model, temperature=0, max_tokens=120,
            messages=[{"role": "user", "content": f"{question}\n(100 EUR = {mad} MAD). Réponds en une phrase."}])
        answer = resp.choices[0].message.content
        span.set_attribute("agentlens.run.success", True)
        return answer


def demo_langchain():
    from langchain_core.language_models.fake_chat_models import FakeListChatModel
    from langchain_core.prompts import ChatPromptTemplate

    from agentlens.sdk.integrations.langchain import AgentLensCallbackHandler
    chain = ChatPromptTemplate.from_messages([("user", "{q}")]) | FakeListChatModel(responses=["Réponse LangChain."])
    return chain.invoke({"q": "Bonjour"}, config={"callbacks": [AgentLensCallbackHandler("chaine-langchain")]}).content


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", default="mock", choices=["mock", "ollama"])
    args = ap.parse_args()
    sdk.init("exemple-externe")
    client = get_client(args.llm)
    model = "mock" if args.llm == "mock" else settings.llm_model
    print("agent maison :", agent_maison("Combien font 100 euros en dirhams ?", client, model))
    print("langchain    :", demo_langchain())
    sdk.flush()
    print("Traces enregistrées dans", settings.db_path)
