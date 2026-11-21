from pathlib import Path
from langchain_core.tools import StructuredTool
import aiosqlite
from pydantic import BaseModel, Field

# Dynamically locate logs.db relative to this file
DB_PATH = Path(__file__).resolve().parent.parent / "logs.db"

class _RetrievalInput(BaseModel):
    ip_address: str = Field(description="ip_address of a network that you want to retrieve data for")


class EmptyInput(BaseModel):
    """Schema for tools that do not require any input arguments."""
    pass


async def _retrieve_access_logs(ip_address: str):
    print("--------------------------------ip access tool---------------------------------------------- \n")
    if not ip_address or ip_address.strip() == "":
        return {"error": "please provide ip_address"}
    async with aiosqlite.connect(DB_PATH) as db:
        data = await db.execute_fetchall("SELECT * FROM access_logs WHERE ip_address = ?", (ip_address.strip(),))
        return "\n".join([str(row) for row in data]) if data else "No access logs found for this IP."

async def _retrieve_access_logs_all():
    print("--------------------------------all access tool---------------------------------------------- \n")
    async with aiosqlite.connect(DB_PATH) as db:
        data = await db.execute_fetchall("SELECT * FROM access_logs")
        print(f"data :{data} \n")
        return "\n".join([str(row) for row in data]) if data else "No access logs found."

async def _retrieve_error_logs_all():
    print("--------------------------------all error tool---------------------------------------------- \n")
    async with aiosqlite.connect(DB_PATH) as db:
        data = await db.execute_fetchall("SELECT * FROM error_logs")
        print(f"data :{data} \n")
        return "\n".join([str(row) for row in data]) if data else "No error logs found."

async def _retrieve_error_logs(ip_address: str):
    print("--------------------------------ip error tool---------------------------------------------- \n")
    if not ip_address or ip_address.strip() == "":
        return {"error": "please provide ip_address"}
    async with aiosqlite.connect(DB_PATH) as db:
        data = await db.execute_fetchall("SELECT * FROM error_logs WHERE ip_address = ?", (ip_address.strip(),))
        return "\n".join([str(row) for row in data]) if data else "No error logs found for this IP."

retrieve_access_tool = StructuredTool(
    func=None,
    name="retrieve_access_tool",
    description="""This tool helps in retrieval of access logs of a provided IP address.
    args:
        ip_address: string of IP address you want to retrieve
    returns: string of data retrieved from database of respective IP address""",
    args_schema=_RetrievalInput,
    coroutine=_retrieve_access_logs
)


retrieve_error_tool = StructuredTool(
    func=None,
    name="retrieve_error_tool",
    description="""This tool helps in retrieval of error logs of a provided IP address.
    args:
        ip_address: string of IP address you want to retrieve
    returns: string of data retrieved from database of respective IP address""",
    args_schema=_RetrievalInput,
    coroutine=_retrieve_error_logs
)

retrieve_all_error_tool = StructuredTool(
    func=None,
    name="retrieve_all_error_tool",
    description="""This tool helps in retrieval of all error logs present in database.
    returns: string of data retrieved from database""",
    args_schema=EmptyInput,
    coroutine=_retrieve_error_logs_all
)

retrieve_all_access_tool = StructuredTool(
    func=None,
    name="retrieve_all_access_tool",
    description="""This tool helps in retrieval of all access logs present in database.
    returns: string of data retrieved from database""",
    args_schema=EmptyInput,
    coroutine=_retrieve_access_logs_all
)