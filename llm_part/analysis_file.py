"""LangGraph Workflow for analyzing security alerts or raw logs with structured LLM output."""

import os
import logging
from pathlib import Path
from typing import TypedDict, Literal, List, Optional
from dotenv import load_dotenv

from langgraph.graph import START, StateGraph, END
from langchain_groq import ChatGroq
from langchain_core.messages import SystemMessage, HumanMessage
from pydantic import BaseModel, Field

from llm_part.PROMPTS import ANALYSIS_INITIAL_PROMPT
from db.connection import get_pool

logger = logging.getLogger("webloganalyzer.analysis")

# Load environment variables
load_dotenv(Path(__file__).resolve().parent.parent / ".env")


class AnalysisState(TypedDict):
    item_id: Optional[str]
    ip_address: Optional[str]
    data: str
    description: str
    type: Literal["log", "error", "alert"]


class LOGSState(TypedDict):
    data: List[AnalysisState]


# Pydantic Models for Structured Output
class IndexClass(BaseModel):
    index: int = Field(description="The exact index number of the item from the input list")
    description: str = Field(description="The generated technical description for the item")


class Description(BaseModel):
    descriptions: List[IndexClass] = Field(description="A complete list of descriptions, one for every single item provided.")


# Model configuration - loaded securely from environment variable
api_key = os.getenv("GROQ_API_KEY")
if not api_key:
    raise ValueError("GROQ_API_KEY is not set. Please set it in your .env file.")

model = ChatGroq(model="openai/gpt-oss-120b", api_key=api_key)
structured_model = model.with_structured_output(Description)


async def analysis_node(state: LOGSState) -> LOGSState:
    """Invokes LLM with structured output to generate concise technical descriptions."""
    data_list = state["data"]
    if not data_list:
        return {"data": []}

    llm_data = "\n".join(f"Index {i}: {item['data']}" for i, item in enumerate(data_list))

    res = await structured_model.ainvoke([
        SystemMessage(content=ANALYSIS_INITIAL_PROMPT),
        HumanMessage(content=llm_data)
    ])

    updated_data = []
    for i, item in enumerate(data_list):
        match = next((desc.description for desc in res.descriptions if desc.index == i), "No description generated")
        new_item = item.copy()
        new_item["description"] = match
        updated_data.append(new_item)

    return {"data": updated_data}


async def write_sql(state: LOGSState) -> LOGSState:
    """Updates analyzed descriptions back to PostgreSQL."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        for item in state["data"]:
            item_type = item.get("type")
            item_id = item.get("item_id")
            desc = item.get("description")

            if not desc:
                continue

            if item_type == "alert" and item_id:
                await conn.execute(
                    """
                    UPDATE security_alerts
                    SET llm_analysis = $1, updated_at = NOW()
                    WHERE alert_id = $2
                    """,
                    desc,
                    item_id,
                )
            elif item_type == "log" and item_id:
                try:
                    await conn.execute(
                        "UPDATE access_logs SET parse_error = $1 WHERE id = $2",
                        desc,
                        int(item_id),
                    )
                except Exception:
                    pass

    return state


graph = StateGraph(LOGSState)
graph.add_node("analysis_node", analysis_node)
graph.add_node("write_sql", write_sql)

graph.add_edge(START, "analysis_node")
graph.add_edge("analysis_node", "write_sql")
graph.add_edge("write_sql", END)

wf = graph.compile()


async def analyze_unreviewed_alerts(limit: int = 5) -> int:
    """Fetch recent open alerts without LLM analysis and run them through LangGraph."""
    pool = await get_pool()
    async with pool.acquire() as conn:
        rows = await conn.fetch(
            """
            SELECT alert_id, client_ip, rule_name, severity, event_count, paths_targeted, details
            FROM security_alerts
            WHERE llm_analysis IS NULL
            ORDER BY last_seen DESC
            LIMIT $1
            """,
            limit,
        )

    if not rows:
        return 0

    batch = []
    for r in rows:
        data_str = (
            f"Alert: {r['rule_name']} (Severity: {r['severity']}) for IP {r['client_ip']}. "
            f"Event count: {r['event_count']}. Targeted paths: {r['paths_targeted']}. Details: {r['details']}"
        )
        batch.append({
            "item_id": r["alert_id"],
            "ip_address": r["client_ip"],
            "data": data_str,
            "description": "",
            "type": "alert",
        })

    await wf.ainvoke({"data": batch})
    return len(batch)
