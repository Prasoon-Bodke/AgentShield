"""LangGraph agent backed by a Groq-hosted Llama model."""

from __future__ import annotations


class AgentError(Exception):
    """Raised when the agent or underlying LLM call fails."""


def run_agent(
    message: str,
    role: str,
    session_id: str,
    document_context: str = "",
) -> tuple[str, list[dict]]:
    """TODO (Member 1): Implement LangGraph agent routing all tool calls via guarded_call."""
    return ("Agent not implemented yet.", [])
