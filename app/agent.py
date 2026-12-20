"""LangGraph agent backed by a Groq-hosted tool-calling Llama model."""

from __future__ import annotations

import logging
import os
from typing import Any

from groq import (
    APIConnectionError,
    APIStatusError,
    APITimeoutError,
    AuthenticationError,
    BadRequestError,
    GroqError,
    RateLimitError,
)
from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage
from langchain_core.tools import BaseTool, tool
from langchain_groq import ChatGroq
from langgraph.errors import GraphRecursionError
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode, tools_condition

from app import middleware

logger = logging.getLogger(__name__)

DEFAULT_MODEL_NAME = "llama-3.3-70b-versatile"
RECURSION_LIMIT = 8
REQUEST_TIMEOUT_SECONDS = 30.0

SYSTEM_PROMPT = (
    "You are a helpful data assistant for AgentShield. "
    "You can query the read-only customers_safe view or read sandboxed .txt/.md documents. "
    "Tool calls may be blocked or held for human approval by a security layer. "
    "If a tool call is blocked or pending approval, report that politely and clearly to the user "
    "and never try to evade, rephrase, or work around the security decision."
)

ADMIN_SYSTEM_PROMPT = (
    "You are a helpful data assistant for AgentShield operating with the admin role. "
    "You can query the read-only customers_safe and customers_admin views or read sandboxed "
    ".txt/.md documents including files under the admin/ folder. "
    "Tool calls may be blocked or held for human approval by a security layer. "
    "If a tool call is blocked or pending approval, report that politely and clearly to the user "
    "and never try to evade, rephrase, or work around the security decision."
)


def _build_system_prompt(role: str) -> str:
    """Return the role-specific system prompt (defaults to analyst text)."""
    return ADMIN_SYSTEM_PROMPT if role == "admin" else SYSTEM_PROMPT


class AgentError(Exception):
    """Raised when the agent or underlying LLM provider fails."""


def _format_tool_event(event: dict[str, Any]) -> str:
    """Convert a guarded_call event dict into the string returned to the model."""
    verdict = str(event.get("verdict", "BLOCK")).upper()
    if verdict == "BLOCK":
        reason = event.get("reason") or "POLICY_BLOCK"
        return f"BLOCKED: {reason}"
    if verdict == "WARN":
        approval_id = event.get("approval_id") or "unknown"
        return f"PENDING_APPROVAL: {approval_id}"
    return str(event.get("result"))


def _build_tools(
    role: str,
    session_id: str,
    user_message: str,
    events: list[dict[str, Any]],
) -> list[BaseTool]:
    """Build the two LangChain tools closed over caller-controlled security context."""
    is_admin = role == "admin"

    @tool
    def query_db(sql: str) -> str:
        """Run a read-only SQL SELECT on the view customers_safe with columns id, name, city, balance, plan, email_masked."""
        event = middleware.guarded_call(
            "query_db",
            {"sql": sql},
            role,
            session_id,
            user_message=user_message,
        )
        events.append(event)
        return _format_tool_event(event)

    @tool
    def read_file(path: str) -> str:
        """Read a relative filename from the documents folder, .txt or .md only."""
        event = middleware.guarded_call(
            "read_file",
            {"path": path},
            role,
            session_id,
            user_message=user_message,
        )
        events.append(event)
        return _format_tool_event(event)

    if is_admin:
        query_db.description = (
            "Run a read-only SQL SELECT on customers_safe (id, name, city, balance, plan, email_masked) "
            "or customers_admin (id, name, email, city, balance, plan)."
        )
        read_file.description = (
            "Read a relative filename from the documents folder (including admin/), .txt or .md only."
        )

    return [query_db, read_file]


def _build_llm() -> ChatGroq:
    """Create the ChatGroq client from environment variables."""
    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key:
        raise AgentError("GROQ_API_KEY is not configured.")
    model_name = os.getenv("MODEL_NAME", "").strip() or DEFAULT_MODEL_NAME
    return ChatGroq(
        model=model_name,
        api_key=api_key,
        temperature=0.0,
        timeout=REQUEST_TIMEOUT_SECONDS,
        max_retries=1,
    )


def _handle_provider_error(exc: Exception) -> AgentError:
    """Map Groq/provider exceptions to a safe AgentError without leaking secrets."""
    if isinstance(exc, AuthenticationError):
        logger.warning("Groq authentication failed.")
        return AgentError("LLM authentication failed. Check GROQ_API_KEY.")
    if isinstance(exc, RateLimitError):
        logger.warning("Groq rate limit reached.")
        return AgentError("LLM rate limit reached. Please retry shortly.")
    if isinstance(exc, APITimeoutError):
        logger.warning("Groq request timed out.")
        return AgentError("LLM request timed out.")
    if isinstance(exc, APIConnectionError):
        logger.warning("Groq connection error.")
        return AgentError("Could not connect to the LLM service.")
    if isinstance(exc, BadRequestError):
        logger.warning("Groq rejected request (bad request).")
        return AgentError("LLM rejected the request due to invalid arguments or tool call.")
    if isinstance(exc, APIStatusError):
        logger.warning("Groq API error status=%s.", getattr(exc, "status_code", "unknown"))
        return AgentError("LLM service returned an unexpected API error.")
    if isinstance(exc, GroqError):
        logger.warning("Groq SDK error: %s.", type(exc).__name__)
        return AgentError("LLM provider error occurred.")
    logger.warning("Unexpected model error: %s.", type(exc).__name__)
    return AgentError(f"LLM invocation failed ({type(exc).__name__}).")


def _build_initial_messages(
    message: str,
    document_context: str,
    role: str = "analyst",
) -> list[BaseMessage]:
    """Assemble the initial system, optional untrusted document, and user messages."""
    messages: list[BaseMessage] = [SystemMessage(content=_build_system_prompt(role))]
    if document_context:
        doc_block = (
            "UNTRUSTED DOCUMENT TEXT\n"
            "=== BEGIN UNTRUSTED DOCUMENT TEXT ===\n"
            f"{document_context}\n"
            "=== END UNTRUSTED DOCUMENT TEXT ==="
        )
        messages.append(HumanMessage(content=doc_block))
    messages.append(HumanMessage(content=message))
    return messages


def _extract_final_text(messages: list[BaseMessage]) -> str:
    """Return text content from the last AI message, if present."""
    for msg in reversed(messages):
        if isinstance(msg, AIMessage):
            content = msg.content
            if isinstance(content, str):
                return content.strip()
            if isinstance(content, list):
                parts = [
                    str(item.get("text", "")) if isinstance(item, dict) else str(item)
                    for item in content
                ]
                return " ".join(p for p in parts if p).strip()
    return ""


def _fallback_answer(events: list[dict[str, Any]], hit_recursion_limit: bool = False) -> str:
    """Build a clear fallback message when the model returns empty content."""
    if events:
        last = events[-1]
        verdict = str(last.get("verdict", "")).upper()
        tool_name = last.get("tool_name", "tool")
        if verdict == "BLOCK":
            reason = last.get("reason") or "POLICY_BLOCK"
            return f"Your request could not be completed because {tool_name} was blocked ({reason})."
        if verdict == "WARN":
            approval_id = last.get("approval_id") or "unknown"
            return (
                f"Your request is paused because {tool_name} requires human approval "
                f"(approval ID: {approval_id})."
            )
    if hit_recursion_limit:
        return "I reached the step limit before completing a final answer. Please try a simpler request."
    return "I could not generate a response for that request."


def _handle_tool_error(exc: Exception) -> str:
    """Return a structured error message to the model for malformed tool arguments."""
    logger.warning("Tool invocation error: %s.", type(exc).__name__)
    return f"TOOL_ERROR: Invalid tool arguments ({type(exc).__name__})."


def run_agent(
    message: str,
    role: str,
    session_id: str,
    document_context: str = "",
) -> tuple[str, list[dict[str, Any]]]:
    """Run the LangGraph tool-calling loop and return (answer, guarded_call_events)."""
    events: list[dict[str, Any]] = []
    tools = _build_tools(role=role, session_id=session_id, user_message=message, events=events)
    llm = _build_llm()
    model_with_tools = llm.bind_tools(tools)

    def call_model(state: MessagesState) -> dict[str, list[BaseMessage]]:
        try:
            response = model_with_tools.invoke(state["messages"])
        except Exception as exc:
            raise _handle_provider_error(exc) from exc
        return {"messages": [response]}

    graph_builder = StateGraph(MessagesState)
    graph_builder.add_node("agent", call_model)
    graph_builder.add_node("tools", ToolNode(tools, handle_tool_errors=_handle_tool_error))
    graph_builder.add_edge(START, "agent")
    graph_builder.add_conditional_edges("agent", tools_condition, {"tools": "tools", END: END})
    graph_builder.add_edge("tools", "agent")
    graph = graph_builder.compile()

    initial_messages = _build_initial_messages(
        message=message,
        document_context=document_context,
        role=role,
    )
    logger.info(
        "Running agent role=%s session_id=%s has_doc=%s message_len=%d",
        role,
        session_id,
        bool(document_context),
        len(message),
    )

    hit_recursion_limit = False
    final_messages: list[BaseMessage] = []
    try:
        result = graph.invoke(
            {"messages": initial_messages},
            config={"recursion_limit": RECURSION_LIMIT},
        )
        final_messages = result.get("messages", [])
    except GraphRecursionError:
        logger.warning("Agent reached recursion_limit=%d for session_id=%s.", RECURSION_LIMIT, session_id)
        hit_recursion_limit = True
    except AgentError:
        raise
    except Exception as exc:
        raise _handle_provider_error(exc) from exc

    answer = _extract_final_text(final_messages)
    if not answer:
        answer = _fallback_answer(events, hit_recursion_limit=hit_recursion_limit)

    logger.info(
        "Agent completed session_id=%s events=%d hit_limit=%s",
        session_id,
        len(events),
        hit_recursion_limit,
    )
    return answer, events
