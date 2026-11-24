"""LangChain Structured Tools for WebLogAnalyzer querying PostgreSQL evidence."""

import logging
from typing import Optional, Dict, Any, List
from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

from db.connection import get_pool

logger = logging.getLogger("webloganalyzer.tools")

MAX_TOOL_ROWS = 50


class _RetrievalInput(BaseModel):
    ip_address: str = Field(description="Client IP address to retrieve logs or evidence for")


class _RecentLogsInput(BaseModel):
    limit: Optional[int] = Field(default=25, description="Maximum number of recent records to return (max 50)")


class _AlertsInput(BaseModel):
    severity: Optional[str] = Field(default=None, description="Optional severity filter: low, medium, high, critical")
    limit: Optional[int] = Field(default=20, description="Maximum number of alerts to return (max 50)")


class _EvidenceInput(BaseModel):
    alert_id: str = Field(description="The unique alert ID (e.g., ALERT-20261124...) to retrieve concrete log evidence for")


class EmptyInput(BaseModel):
    """Schema for tools that do not require input arguments."""
    pass


async def _retrieve_access_logs(ip_address: str) -> str:
    if not ip_address or not ip_address.strip():
        return "Error: Please provide a valid IP address."

    clean_ip = ip_address.strip()
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT id, timestamp, method, request_path, status_code, response_bytes, user_agent
                FROM access_logs
                WHERE client_ip = $1
                ORDER BY timestamp DESC
                LIMIT $2
                """,
                clean_ip,
                MAX_TOOL_ROWS,
            )

        if not rows:
            return f"No access logs found for IP: {clean_ip}"

        lines = [
            f"[ID:{r['id']} | {r['timestamp'].strftime('%Y-%m-%d %H:%M:%S%z')} | {r['method']} {r['request_path']} | Status: {r['status_code']} | Bytes: {r['response_bytes']} | UA: {r['user_agent'][:60] if r['user_agent'] else '-'}]"
            for r in rows
        ]
        return f"Found {len(rows)} access log records for IP {clean_ip}:\n" + "\n".join(lines)
    except Exception as exc:
        logger.error(f"Error retrieving access logs for {clean_ip}: {exc}")
        return f"Database error querying access logs for IP {clean_ip}: {exc}"


async def _retrieve_access_logs_all() -> str:
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT id, client_ip, timestamp, method, request_path, status_code, response_bytes
                FROM access_logs
                ORDER BY timestamp DESC
                LIMIT $1
                """,
                MAX_TOOL_ROWS,
            )

        if not rows:
            return "No access logs found in database."

        lines = [
            f"[ID:{r['id']} | IP: {r['client_ip']} | {r['timestamp'].strftime('%Y-%m-%d %H:%M:%S%z')} | {r['method']} {r['request_path']} | Status: {r['status_code']} | Bytes: {r['response_bytes']}]"
            for r in rows
        ]
        return f"Retrieved {len(rows)} most recent access logs:\n" + "\n".join(lines)
    except Exception as exc:
        logger.error(f"Error retrieving all access logs: {exc}")
        return f"Database error querying all access logs: {exc}"


async def _retrieve_error_logs(ip_address: str) -> str:
    if not ip_address or not ip_address.strip():
        return "Error: Please provide a valid IP address."

    clean_ip = ip_address.strip()
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT id, timestamp, severity, process_id, error_message
                FROM error_logs
                WHERE client_ip = $1
                ORDER BY timestamp DESC
                LIMIT $2
                """,
                clean_ip,
                MAX_TOOL_ROWS,
            )

        if not rows:
            return f"No error logs found for IP: {clean_ip}"

        lines = [
            f"[ID:{r['id']} | {r['timestamp'].strftime('%Y-%m-%d %H:%M:%S%z')} | [{r['severity'].upper()}] PID:{r['process_id']} | Msg: {r['error_message'][:120]}]"
            for r in rows
        ]
        return f"Found {len(rows)} error log records for IP {clean_ip}:\n" + "\n".join(lines)
    except Exception as exc:
        logger.error(f"Error retrieving error logs for {clean_ip}: {exc}")
        return f"Database error querying error logs for IP {clean_ip}: {exc}"


async def _retrieve_error_logs_all() -> str:
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                """
                SELECT id, client_ip, timestamp, severity, process_id, error_message
                FROM error_logs
                ORDER BY timestamp DESC
                LIMIT $1
                """,
                MAX_TOOL_ROWS,
            )

        if not rows:
            return "No error logs found in database."

        lines = [
            f"[ID:{r['id']} | IP: {r['client_ip'] or 'N/A'} | {r['timestamp'].strftime('%Y-%m-%d %H:%M:%S%z')} | [{r['severity'].upper()}] | Msg: {r['error_message'][:120]}]"
            for r in rows
        ]
        return f"Retrieved {len(rows)} most recent error logs:\n" + "\n".join(lines)
    except Exception as exc:
        logger.error(f"Error retrieving all error logs: {exc}")
        return f"Database error querying all error logs: {exc}"


async def _retrieve_security_alerts(severity: Optional[str] = None, limit: int = 20) -> str:
    bounded_limit = min(max(1, limit), 50)
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            if severity and severity.strip():
                rows = await conn.fetch(
                    """
                    SELECT alert_id, client_ip, rule_name, severity, confidence, event_count, first_seen, last_seen, paths_targeted, status
                    FROM security_alerts
                    WHERE severity = $1
                    ORDER BY last_seen DESC
                    LIMIT $2
                    """,
                    severity.strip().lower(),
                    bounded_limit,
                )
            else:
                rows = await conn.fetch(
                    """
                    SELECT alert_id, client_ip, rule_name, severity, confidence, event_count, first_seen, last_seen, paths_targeted, status
                    FROM security_alerts
                    ORDER BY last_seen DESC
                    LIMIT $1
                    """,
                    bounded_limit,
                )

        if not rows:
            return "No security alerts found matching query."

        lines = []
        for r in rows:
            paths = ", ".join(r["paths_targeted"][:3]) if r["paths_targeted"] else "N/A"
            lines.append(
                f"[AlertID: {r['alert_id']} | Rule: {r['rule_name']} | IP: {r['client_ip'] or 'N/A'} | "
                f"Severity: {r['severity'].upper()} (Conf: {r['confidence']}) | Events: {r['event_count']} | "
                f"Seen: {r['first_seen'].strftime('%H:%M:%S')} to {r['last_seen'].strftime('%H:%M:%S')} | Target: {paths}]"
            )
        return f"Active Security Alerts ({len(rows)}):\n" + "\n".join(lines)
    except Exception as exc:
        logger.error(f"Error retrieving security alerts: {exc}")
        return f"Database error querying security alerts: {exc}"


async def _retrieve_alert_evidence(alert_id: str) -> str:
    clean_id = alert_id.strip()
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            alert = await conn.fetchrow(
                """
                SELECT alert_id, client_ip, rule_name, severity, evidence_ids, details
                FROM security_alerts
                WHERE alert_id = $1
                """,
                clean_id,
            )

            if not alert:
                return f"No security alert found with ID {clean_id}."

            evidence_ids = alert["evidence_ids"] or []
            if not evidence_ids:
                return f"Alert {clean_id} has no linked evidence log IDs recorded."

            logs = await conn.fetch(
                """
                SELECT id, timestamp, method, request_path, status_code, raw_log
                FROM access_logs
                WHERE id = ANY($1::bigint[])
                ORDER BY timestamp ASC
                LIMIT 30
                """,
                evidence_ids,
            )

        evidence_summary = [
            f"Alert ID: {clean_id} ({alert['rule_name']} | Severity: {alert['severity'].upper()} | IP: {alert['client_ip']})",
            f"Linked Evidence Logs ({len(logs)} entries):",
        ]
        for l in logs:
            evidence_summary.append(
                f"  - [Log #{l['id']}] {l['timestamp'].strftime('%Y-%m-%d %H:%M:%S')} -> {l['method']} {l['request_path']} (Status: {l['status_code']})"
            )
        return "\n".join(evidence_summary)
    except Exception as exc:
        logger.error(f"Error retrieving evidence for alert {clean_id}: {exc}")
        return f"Database error querying evidence for alert {clean_id}: {exc}"


async def _investigate_ip_summary(ip_address: str) -> str:
    clean_ip = ip_address.strip()
    try:
        pool = await get_pool()
        async with pool.acquire() as conn:
            stats = await conn.fetchrow(
                """
                SELECT
                    COUNT(*) as total_reqs,
                    MIN(timestamp) as first_seen,
                    MAX(timestamp) as last_seen,
                    COUNT(*) FILTER (WHERE status_code >= 400 AND status_code < 500) as client_errors,
                    COUNT(*) FILTER (WHERE status_code >= 500) as server_errors
                FROM access_logs
                WHERE client_ip = $1
                """,
                clean_ip,
            )

            top_paths = await conn.fetch(
                """
                SELECT request_path, COUNT(*) as count
                FROM access_logs
                WHERE client_ip = $1
                GROUP BY request_path
                ORDER BY count DESC
                LIMIT 5
                """,
                clean_ip,
            )

            alerts = await conn.fetch(
                """
                SELECT alert_id, rule_name, severity, event_count, last_seen
                FROM security_alerts
                WHERE client_ip = $1
                ORDER BY last_seen DESC
                LIMIT 5
                """,
                clean_ip,
            )

        summary = [
            f"=== Security Investigation Dossier for IP: {clean_ip} ===",
            f"Total Access Requests: {stats['total_reqs']}",
            f"Client Errors (4xx): {stats['client_errors']} | Server Errors (5xx): {stats['server_errors']}",
            f"First Seen: {stats['first_seen']} | Last Seen: {stats['last_seen']}",
            "",
            "Top Targeted Endpoints:",
        ]
        for p in top_paths:
            summary.append(f"  - {p['request_path']}: {p['count']} requests")

        summary.append("")
        summary.append(f"Associated Security Alerts ({len(alerts)}):")
        if alerts:
            for a in alerts:
                summary.append(f"  - [{a['severity'].upper()}] {a['rule_name']} (Alert ID: {a['alert_id']})")
        else:
            summary.append("  - None triggered.")

        return "\n".join(summary)
    except Exception as exc:
        logger.error(f"Error compiling IP summary for {clean_ip}: {exc}")
        return f"Database error compiling summary for IP {clean_ip}: {exc}"


retrieve_access_tool = StructuredTool(
    func=None,
    name="retrieve_access_tool",
    description="Retrieve recent Nginx access logs for a specific client IP address from PostgreSQL.",
    args_schema=_RetrievalInput,
    coroutine=_retrieve_access_logs,
)

retrieve_error_tool = StructuredTool(
    func=None,
    name="retrieve_error_tool",
    description="Retrieve recent Nginx error logs for a specific client IP address from PostgreSQL.",
    args_schema=_RetrievalInput,
    coroutine=_retrieve_error_logs,
)

retrieve_all_error_tool = StructuredTool(
    func=None,
    name="retrieve_all_error_tool",
    description="Retrieve the most recent Nginx error logs across all servers from PostgreSQL.",
    args_schema=EmptyInput,
    coroutine=_retrieve_error_logs_all,
)

retrieve_all_access_tool = StructuredTool(
    func=None,
    name="retrieve_all_access_tool",
    description="Retrieve the most recent Nginx access logs across all clients from PostgreSQL.",
    args_schema=EmptyInput,
    coroutine=_retrieve_access_logs_all,
)

retrieve_security_alerts_tool = StructuredTool(
    func=None,
    name="retrieve_security_alerts_tool",
    description="Retrieve recent security alerts generated by the deterministic detection engine. Supports filtering by severity (low, medium, high, critical).",
    args_schema=_AlertsInput,
    coroutine=_retrieve_security_alerts,
)

retrieve_alert_evidence_tool = StructuredTool(
    func=None,
    name="retrieve_alert_evidence_tool",
    description="Retrieve exact stored Nginx log entries that served as concrete evidence for a given alert ID.",
    args_schema=_EvidenceInput,
    coroutine=_retrieve_alert_evidence,
)

investigate_ip_summary_tool = StructuredTool(
    func=None,
    name="investigate_ip_summary_tool",
    description="Compile a comprehensive security profile for an IP address including request counts, top requested paths, error breakdown, and all linked security alerts.",
    args_schema=_RetrievalInput,
    coroutine=_investigate_ip_summary,
)
