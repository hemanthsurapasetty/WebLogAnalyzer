import os
from pathlib import Path
from dotenv import load_dotenv
from langchain_groq import ChatGroq
from langgraph.graph import START, StateGraph, END
from langchain_core.messages import BaseMessage, SystemMessage, HumanMessage
from langgraph.graph.message import add_messages, RemoveMessage
from langchain_core.messages.utils import trim_messages, count_tokens_approximately
from langgraph.prebuilt import ToolNode, tools_condition
from PROMPTS import CHATBOT_INITIAL_PROMPT, SYSTEM_PROMPT_NOT_SUMMARY, SYSTEM_PROMPT_SUMMARY, TOOLS_PROMPT
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from tools_for_model import retrieve_access_tool, retrieve_error_tool, retrieve_all_error_tool, retrieve_all_access_tool
from typing import TypedDict, Annotated, Literal
import sqlite3

# Load environment variables
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

CHECKPOINT_DB_PATH = Path(__file__).resolve().parent / "checkpoints.db"

class ChatState(TypedDict):
    messages : Annotated[list[BaseMessage], add_messages]
    summary : str
    error : str

api_key = os.getenv("GROQ_API_KEY")
model = ChatGroq(model = "openai/gpt-oss-120b", api_key=api_key)


_MAX_TOKENS_ALLOWED = 5000

def _num_tokens(state : ChatState):
    if state.get("summary"):
        return count_tokens_approximately([state.get("summary")] + state["messages"])
    else:
        return count_tokens_approximately(state["messages"])


async def message_summarizer(state : ChatState):

    remaining_msgs = trim_messages(
        state["messages"],
        max_tokens = _MAX_TOKENS_ALLOWED,
        strategy = "last",
        token_counter = count_tokens_approximately,
        allow_partial = False
    )

    remaining_ids = {msg.id for msg in remaining_msgs}

    extra_msgs = [msg for msg in state["messages"] if msg.id not in remaining_ids]

    if not extra_msgs:
        return {}

    current_summary = state.get("summary")

    if current_summary:
        prompt = [SystemMessage(content = SYSTEM_PROMPT_SUMMARY), HumanMessage(content = f"Summary : {current_summary} \n Extra Messages : {extra_msgs}")]

    else:
        prompt = [SystemMessage(content = SYSTEM_PROMPT_NOT_SUMMARY), HumanMessage(content = f"Extra Messages : {extra_msgs}")]

    response = await model.ainvoke(prompt)
    summary_generated = response.content

    return {"summary" : summary_generated, "messages" : [RemoveMessage(id = msg.id) for msg in extra_msgs]}

def check_num_tokens(state : ChatState) -> Literal["in_limit", "exceed"]:
    num_tokens = _num_tokens(state)
    if(num_tokens > _MAX_TOKENS_ALLOWED):
        return "exceed"
    else:
        return "in_limit"


async def chat_node(state):
    # 1. Grab the initial prompt and the summary from the state
    sys_content = CHATBOT_INITIAL_PROMPT + "\n" + TOOLS_PROMPT
    summary = state.get("summary", "")
    
    # 2. If a summary exists, append it to the system prompt's text
    if summary:
        sys_content += f"\n\nSummary of conversation so far:\n{summary}"
        
    # 3. Start building the flat list of messages to send to the LLM
    messages_to_send = [SystemMessage(content=sys_content)]
    
    # 4. Safely extend the list with the existing message history.
    messages_to_send.extend(state.get("messages", []))
    
    # 5. Invoke the model with the formatted list
    res = await model.ainvoke(messages_to_send)
    
    # 6. Return the response to update the graph state
    return {"messages": [res]}



def pass_node(state : ChatState):
    return state

tools = [retrieve_access_tool, retrieve_error_tool, retrieve_all_error_tool, retrieve_all_access_tool]
tool_node = ToolNode(tools = tools)
model = model.bind_tools(tools)

graph = StateGraph(ChatState)

graph.add_node("message_summarizer", message_summarizer)
graph.add_node("chat_node", chat_node)
graph.add_node("tools", tool_node)
graph.add_node("pass_node", pass_node)

graph.add_edge(START, "pass_node")
graph.add_conditional_edges("pass_node", check_num_tokens, {"in_limit" : "chat_node", "exceed" : "message_summarizer"})
graph.add_edge("message_summarizer", "chat_node")
graph.add_conditional_edges("chat_node", tools_condition)
graph.add_edge("tools", "chat_node")

import asyncio
async def main():
    async with AsyncSqliteSaver.from_conn_string(str(CHECKPOINT_DB_PATH)) as checkpoint:
        wf = graph.compile(checkpointer = checkpoint)
        user = input("Human : ")
        res = await wf.ainvoke(
            {"messages": HumanMessage(content = user)}, 
            config={"configurable": {"thread_id": "1234"}}
        )
        print(res.get("messages")[-1].content)


if __name__ == "__main__":
    asyncio.run(main())