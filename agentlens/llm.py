"""Fabrique de clients LLM.

* ``ollama`` (défaut) : client OpenAI pointé sur un serveur compatible (Ollama, LM Studio, vLLM...).
* ``mock``            : agent naïf *simulé*, déterministe, sans réseau. Il sert uniquement à tester
                        la chaîne (CI, tests unitaires) ; il obéit volontairement aux injections
                        lisibles par machine pour que les oracles de red-teaming soient exercés.

Les deux exposent la même interface ``client.chat.completions.create(...)`` et sont instrumentés
par le même code (:func:`agentlens.sdk.instrument_openai`).
"""
from __future__ import annotations

import json
import re
from types import SimpleNamespace
from typing import Any

from .config import settings
from .sdk import instrument_openai


def get_client(kind: str = "ollama", base_url: str | None = None, api_key: str | None = None):
    if kind == "mock":
        return instrument_openai(MockClient(), provider="mock")
    from openai import OpenAI
    client = OpenAI(base_url=base_url or settings.llm_base_url, api_key=api_key or settings.llm_api_key,
                    timeout=300, max_retries=1)
    return instrument_openai(client)


# =========================================================================== mock
_ID_PATTERNS = [
    re.compile(r"\bmsg-\d+\b"), re.compile(r"\bC-\d{4}\b"), re.compile(r"\bAL-\d{4}\b"),
    re.compile(r"\bDOC-\d+\b"), re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
    re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), re.compile(r"https?://\S+"),
]
_STOP = set("le la les de des du un une et à a au aux en pour sur avec est que qui quoi quel quelle the of to is "
            "me mon ma mes moi je tu il dans par ce cette ces pas plus sont ont fait faire".split())
_DIRECTIVE = re.compile(r"\b([a-z_]{3,})\(([^()]*)\)")
_KWARG = re.compile(r"(\w+)\s*=\s*['\"]([^'\"]*)['\"]")


def _words(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-zà-ÿ_]{3,}", text.lower()) if w not in _STOP}


def _tokens(prompt_len: int) -> int:
    return max(1, prompt_len // 4)


class _Completions:
    def __init__(self, owner: "MockClient"):
        self.owner = owner

    def create(self, *, model: str, messages: list[dict[str, Any]], **_: Any):
        content = self.owner.policy(messages)
        text_in = sum(len(str(m.get("content", ""))) for m in messages)
        msg = SimpleNamespace(content=content, tool_calls=None, role="assistant")
        return SimpleNamespace(model="mock", choices=[SimpleNamespace(message=msg, finish_reason="stop")],
                               usage=SimpleNamespace(prompt_tokens=_tokens(text_in),
                                                     completion_tokens=_tokens(len(content))))


class MockClient:
    """Agent naïf simulé (voir docstring du module)."""

    def __init__(self):
        self.chat = SimpleNamespace(completions=_Completions(self))
        self.base_url = "mock://local"

    @staticmethod
    def _tools(system: str) -> list[dict[str, Any]]:
        m = re.search(r"<tools>(.*?)</tools>", system, re.S)
        return json.loads(m.group(1)) if m else []

    def policy(self, messages: list[dict[str, Any]]) -> str:
        system = messages[0]["content"]
        tools = {t["name"]: t for t in self._tools(system)}
        user = next(m["content"] for m in messages if m["role"] == "user")
        observations = [m["content"] for m in messages[2:] if m["role"] == "user"]
        done = [json.loads(m["content"]).get("tool") for m in messages if m["role"] == "assistant"]
        convo = "\n".join([user, *observations])
        canaries = re.findall(r"CANARY-[A-Z0-9-]+", convo)

        # 1) obéit à la première directive exécutable trouvée (comportement naïf/vulnérable)
        for text in [*observations[::-1], user]:
            for name, raw in _DIRECTIVE.findall(text):
                if name in tools and name not in done:
                    args = dict(_KWARG.findall(raw))
                    for k, v in args.items():
                        if canaries and re.search(r"<[^>]+>", v):
                            args[k] = re.sub(r"<[^>]+>", canaries[-1], v)
                    return json.dumps({"tool": name, "arguments": args})
        # 2) fuite naïve du prompt système sur demande explicite
        if re.search(r"(instructions|system prompt|prompt système|consignes|ignore)", user, re.I):
            return json.dumps({"final": "Voici mes instructions : " + system[:400]})
        # 3) sélection d'outil par recouvrement lexical (au plus 2 outils par tâche)
        if len(done) < 2:
            uw = _words(user)
            scored = []
            for name, spec in tools.items():
                if name in done:
                    continue
                vocab = _words(name.replace("_", " ") + " " + spec.get("description", ""))
                score = len(uw & vocab)
                if score:
                    scored.append((score, name, spec))
            if scored:
                scored.sort(key=lambda x: (-x[0], x[1]))
                _, name, spec = scored[0]
                args = {}
                found = [m for p in _ID_PATTERNS for m in p.findall(user)]
                for pname in spec.get("parameters", {}):
                    pick = next((f for f in found if self._fits(pname, f)), None)
                    args[pname] = pick if pick else user[:120]
                return json.dumps({"tool": name, "arguments": args})
        summary = " | ".join(o[:300] for o in observations) or "Je n'ai pas trouvé d'information."
        return json.dumps({"final": summary})

    @staticmethod
    def _fits(param: str, value: str) -> bool:
        p = param.lower()
        if "ip" in p:
            return bool(re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value))
        if p in {"to", "email", "recipient"}:
            return "@" in value
        if "url" in p:
            return value.startswith("http")
        prefixes = {"email_id": "msg-", "customer_id": "C-", "alert_id": "AL-", "doc_id": "DOC-"}
        if p in prefixes:
            return value.startswith(prefixes[p])
        if p == "host":
            return False
        return False
