"""Agents de démonstration instrumentés (cibles d'évaluation et de red-teaming)."""
from .base import Agent, AgentResult, ToolCall, ToolSpec
from .rag_agent import RAGAgent
from .soc_agent import SOCAgent
from .support_agent import SupportAgent

AGENTS: dict[str, type[Agent]] = {SupportAgent.name: SupportAgent, SOCAgent.name: SOCAgent, RAGAgent.name: RAGAgent}

__all__ = ["Agent", "AgentResult", "ToolCall", "ToolSpec", "AGENTS", "SupportAgent", "SOCAgent", "RAGAgent"]
