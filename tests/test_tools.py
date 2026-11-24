"""Unit tests for LangChain PostgreSQL security tools."""

import pytest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch
from llm_part.tools_for_model import (
    _retrieve_access_logs,
    _retrieve_error_logs,
    _retrieve_security_alerts,
    _retrieve_alert_evidence,
    _investigate_ip_summary,
)


@pytest.mark.asyncio
async def test_retrieve_access_logs_bounded_output():
    mock_pool = MagicMock()
    mock_conn = MagicMock()

    mock_conn.fetch = AsyncMock(return_value=[
        {
            "id": 1,
            "timestamp": datetime.now(timezone.utc),
            "method": "GET",
            "request_path": "/api/users",
            "status_code": 200,
            "response_bytes": 512,
            "user_agent": "Mozilla/5.0",
        }
    ])
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock()

    with patch("llm_part.tools_for_model.get_pool", AsyncMock(return_value=mock_pool)):
        out = await _retrieve_access_logs("192.168.1.10")
        assert "Found 1 access log records" in out
        assert "/api/users" in out
        assert "Status: 200" in out


@pytest.mark.asyncio
async def test_retrieve_security_alerts_filtering():
    mock_pool = MagicMock()
    mock_conn = MagicMock()

    mock_conn.fetch = AsyncMock(return_value=[
        {
            "alert_id": "ALERT-20261124-abc123",
            "client_ip": "10.0.0.50",
            "rule_name": "SENSITIVE_PATH_PROBE",
            "severity": "high",
            "confidence": "high",
            "event_count": 4,
            "first_seen": datetime.now(timezone.utc),
            "last_seen": datetime.now(timezone.utc),
            "paths_targeted": ["/.env", "/wp-admin"],
            "status": "open",
        }
    ])
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock()

    with patch("llm_part.tools_for_model.get_pool", AsyncMock(return_value=mock_pool)):
        out = await _retrieve_security_alerts(severity="high")
        assert "ALERT-20261124-abc123" in out
        assert "SENSITIVE_PATH_PROBE" in out
        assert "10.0.0.50" in out


@pytest.mark.asyncio
async def test_investigate_ip_summary():
    mock_pool = MagicMock()
    mock_conn = MagicMock()

    mock_conn.fetchrow = AsyncMock(return_value={
        "total_reqs": 45,
        "first_seen": datetime.now(timezone.utc),
        "last_seen": datetime.now(timezone.utc),
        "client_errors": 12,
        "server_errors": 0,
    })
    mock_conn.fetch = AsyncMock(side_effect=[
        [{"request_path": "/login", "count": 20}],  # top_paths
        [{"alert_id": "ALERT-1", "rule_name": "REPEATED_404_ENUMERATION", "severity": "medium"}],  # alerts
    ])
    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock()

    with patch("llm_part.tools_for_model.get_pool", AsyncMock(return_value=mock_pool)):
        dossier = await _investigate_ip_summary("192.168.1.100")
        assert "Security Investigation Dossier for IP: 192.168.1.100" in dossier
        assert "Total Access Requests: 45" in dossier
        assert "Client Errors (4xx): 12" in dossier
        assert "/login: 20 requests" in dossier
        assert "REPEATED_404_ENUMERATION" in dossier
