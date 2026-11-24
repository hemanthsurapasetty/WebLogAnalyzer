"""Continuous Interactive AI Security Chatbot for Nginx log investigation using LangGraph."""

import os
import sys
import uuid
import logging
from pathlib import Path
from typing import TypedDict, Annotated, Literal
from dotenv import load_dotenv

from langchain_groq import ChatGroq
from langgraph.graph import START, StateGraph, END
from langchain_core.messages import BaseMessage, SystemMessage, HumanMessage
from langgraph.graph.message import add_messages, RemoveMessage
from langchain_core.messages.utils import trim_messages, count_tokens_approximately
from langgraph.prebuilt import ToolNode, tools_condition
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

from llm_part.PROMPTS import CHATBOT_INITIAL_PROMPT, SYSTEM_PROMPT_NOT_SUMMARY, SYSTEM_PROMPT_SUMMARY, TOOLS_PROMPT
from llm_part.tools_for_model import (
    retrieve_access_tool,
    retrieve_error_tool,
    retrieve_all_error_tool,
    retrieve_all_access_tool,
    retrieve_security_alerts_tool,
    retrieve_alert_evidence_tool,
    investigate_ip_summary_tool,
)
from db.connection import init_pool, close_pool

logger = logging.getLogger("webloganalyzer.chatbot")

# Load environment variables
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

CHECKPOINT_DB_PATH = Path(__file__).resolve().parent / "checkpoints.db"


class ChatState(TypedDict):
    messages: Annotated[list[BaseMessage], add_messages]
    summary: str
    error: str


# Model configuration
api_key = os.getenv("GROQ_API_KEY")
model = ChatGroq(model="openai/gpt-oss-120b", api_key=api_key)

_MAX_TOKENS_ALLOWED = 5000


def _num_tokens(state: ChatState):
    if state.get("summary"):
        return count_tokens_approximately([state.get("summary")] + state["messages"])
    else:
        return count_tokens_approximately(state["messages"])


async def message_summarizer(state: ChatState):
    """Trims old messages and updates a compact running summary once token threshold is exceeded."""
    remaining_msgs = trim_messages(
        state["messages"],
        max_tokens=_MAX_TOKENS_ALLOWED,
        strategy="last",
        token_counter=count_tokens_approximately,
        allow_partial=False,
    )

    remaining_ids = {msg.id for msg in remaining_msgs}
    extra_msgs = [msg for msg in state["messages"] if msg.id not in remaining_ids]

    if not extra_msgs:
        return {}

    current_summary = state.get("summary")
    if current_summary:
        prompt = [
            SystemMessage(content=SYSTEM_PROMPT_SUMMARY),
            HumanMessage(content=f"Summary : {current_summary} \n Extra Messages : {extra_msgs}")
        ]
    else:
        prompt = [
            SystemMessage(content=SYSTEM_PROMPT_NOT_SUMMARY),
            HumanMessage(content=f"Extra Messages : {extra_msgs}")
        ]

    response = await model.ainvoke(prompt)
    summary_generated = response.content

    return {
        "summary": summary_generated,
        "messages": [RemoveMessage(id=msg.id) for msg in extra_msgs],
    }


def check_num_tokens(state: ChatState) -> Literal["in_limit", "exceed"]:
    num_tokens = _num_tokens(state)
    return "exceed" if num_tokens > _MAX_TOKENS_ALLOWED else "in_limit"


async def chat_node(state: ChatState):
    """Assembles prompt with system instructions, running summary, and message history, then invokes model."""
    sys_content = CHATBOT_INITIAL_PROMPT + "\n" + TOOLS_PROMPT
    summary = state.get("summary", "")

    if summary:
        sys_content += f"\n\nSummary of investigation so far:\n{summary}"

    messages_to_send = [SystemMessage(content=sys_content)]
    messages_to_send.extend(state.get("messages", []))

    res = await model.ainvoke(messages_to_send)
    return {"messages": [res]}


def pass_node(state: ChatState):
    return state


# Register all tools with LangGraph ToolNode
tools = [
    retrieve_access_tool,
    retrieve_error_tool,
    retrieve_all_error_tool,
    retrieve_all_access_tool,
    retrieve_security_alerts_tool,
    retrieve_alert_evidence_tool,
    investigate_ip_summary_tool,
]
tool_node = ToolNode(tools=tools)
model = model.bind_tools(tools)

# Build LangGraph workflow
graph = StateGraph(ChatState)
graph.add_node("message_summarizer", message_summarizer)
graph.add_node("chat_node", chat_node)
graph.add_node("tools", tool_node)
graph.add_node("pass_node", pass_node)

graph.add_edge(START, "pass_node")
graph.add_conditional_edges("pass_node", check_num_tokens, {"in_limit": "chat_node", "exceed": "message_summarizer"})
graph.add_edge("message_summarizer", "chat_node")
graph.add_conditional_edges("chat_node", tools_condition)
graph.add_edge("tools", "chat_node")


import asyncio


async def run_chat_session(thread_id=None):
    """Run an interactive multi-turn investigation session until user exits."""
    session_id = thread_id or f"session_{uuid.uuid4().hex[:8]}"
    config = {"configurable": {"thread_id": session_id}}

    print("=" * 70)
    print("WebLogAnalyzer AI Security Assistant")
    print(f"Session ID: {session_id}")
    print("Type your questions below. Enter 'exit', 'quit', or 'q' to end session.")
    print("=" * 70)

    pool = await init_pool()

    try:
        async with AsyncSqliteSaver.from_conn_string(str(CHECKPOINT_DB_PATH)) as checkpoint:
            wf = graph.compile(checkpointer=checkpoint)

            while True:
                try:
                    user_input = input("\nYou: ").strip()
                except (EOFError, KeyboardInterrupt):
                    print("\nSession interrupted.")
                    break

                if not user_input:
                    continue

                if user_input.lower() in {"exit", "quit", "q"}:
                    print("\nSession terminated.")
                    break

                try:
                    res = await wf.ainvoke(
                        {"messages": [HumanMessage(content=user_input)]},
                        config=config,
                    )
                    assistant_msg = res.get("messages")[-1].content
                    print(f"\nAI: {assistant_msg}")
                except Exception as exc:
                    print(f"\n[Error during query]: {exc}")
    finally:
        await close_pool()


if __name__ == "__main__":
    session_arg = sys.argv[1] if len(sys.argv) > 1 else None
    try:
        asyncio.run(run_chat_session(session_arg))
    except KeyboardInterrupt:
        print("\nGoodbye.")
