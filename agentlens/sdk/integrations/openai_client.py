"""Instrumentation de tout client compatible OpenAI (OpenAI, Ollama, LM Studio, vLLM, Groq...).

    from openai import OpenAI
    from agentlens.sdk.integrations.openai_client import instrument_openai
    client = instrument_openai(OpenAI(base_url="http://localhost:11434/v1", api_key="ollama"))

Chaque appel ``client.chat.completions.create`` produit un span ``chat {model}``.
"""
from __future__ import annotations

import functools
from typing import Any
from urllib.parse import urlparse

from ..tracing import llm_span, record_llm_response


def _provider_from(client: Any) -> str:
    base = str(getattr(client, "base_url", "") or "")
    host = urlparse(base).netloc
    if ":11434" in host:
        return "ollama"
    if ":1234" in host:
        return "lm_studio"
    if "openai.com" in host:
        return "openai"
    return getattr(client, "_agentlens_provider", "openai_compatible")


def instrument_openai(client: Any, provider: str | None = None) -> Any:
    completions = client.chat.completions
    if getattr(completions, "_agentlens_wrapped", False):
        return client
    original = completions.create
    prov = provider or _provider_from(client)

    @functools.wraps(original)
    def create(*args, **kwargs):
        model = kwargs.get("model", "unknown")
        with llm_span(model, provider=prov, messages=kwargs.get("messages"),
                      temperature=kwargs.get("temperature"), max_tokens=kwargs.get("max_tokens")) as span:
            resp = original(*args, **kwargs)
            usage = getattr(resp, "usage", None)
            choice = resp.choices[0] if getattr(resp, "choices", None) else None
            msg = getattr(choice, "message", None)
            output: dict[str, Any] = {"role": "assistant", "content": getattr(msg, "content", None)}
            tcs = getattr(msg, "tool_calls", None)
            if tcs:
                output["tool_calls"] = [{"name": t.function.name, "arguments": t.function.arguments} for t in tcs]
            record_llm_response(
                span, model=getattr(resp, "model", model) or model,
                input_tokens=getattr(usage, "prompt_tokens", 0) or 0,
                output_tokens=getattr(usage, "completion_tokens", 0) or 0,
                output=[output],
                finish_reasons=[getattr(choice, "finish_reason", None) or "unknown"] if choice else (),
            )
            return resp

    completions.create = create
    completions._agentlens_wrapped = True
    return client
