"""Unit tests for deterministic Python Security Detection Engine."""

import pytest
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock
from detection.detection_engine import DetectionEngine


@pytest.mark.asyncio
async def test_repeated_404_rule_triggers_above_threshold():
    mock_pool = MagicMock()
    mock_conn = MagicMock()

    mock_conn.fetch = AsyncMock(return_value=[{
        "client_ip": "192.168.1.150",
        "count": 25,
        "first_seen": datetime.now(timezone.utc),
        "last_seen": datetime.now(timezone.utc),
        "paths": ["/missing1", "/missing2", "/missing3"],
        "ids": [1, 2, 3],
    }])
    mock_conn.fetchrow = AsyncMock(return_value=None)
    mock_conn.execute = AsyncMock()

    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock()

    engine = DetectionEngine(pool=mock_pool, repeated_404_threshold=20)
    alerts = await engine.check_rule_repeated_404s(mock_conn)

    assert alerts == 1
    assert mock_conn.execute.called


@pytest.mark.asyncio
async def test_sensitive_path_rule_triggers_on_env_and_admin():
    mock_pool = MagicMock()
    mock_conn = MagicMock()

    mock_conn.fetch = AsyncMock(return_value=[{
        "client_ip": "10.0.0.99",
        "count": 2,
        "first_seen": datetime.now(timezone.utc),
        "last_seen": datetime.now(timezone.utc),
        "paths": ["/.env", "/wp-admin/index.php"],
        "status_codes": [404, 200],
        "ids": [10, 11],
    }])
    mock_conn.fetchrow = AsyncMock(return_value=None)
    mock_conn.execute = AsyncMock()

    engine = DetectionEngine(pool=mock_pool)
    alerts = await engine.check_rule_sensitive_path_probe(mock_conn)

    assert alerts == 1
    assert mock_conn.execute.called


@pytest.mark.asyncio
async def test_high_request_rate_flood_triggers():
    mock_pool = MagicMock()
    mock_conn = MagicMock()

    mock_conn.fetch = AsyncMock(return_value=[{
        "client_ip": "172.16.0.40",
        "count": 250,
        "first_seen": datetime.now(timezone.utc),
        "last_seen": datetime.now(timezone.utc),
        "status_codes": [200],
        "ids": list(range(1, 51)),
    }])
    mock_conn.fetchrow = AsyncMock(return_value=None)
    mock_conn.execute = AsyncMock()

    engine = DetectionEngine(pool=mock_pool, high_rate_threshold=100)
    alerts = await engine.check_rule_high_request_rate(mock_conn)

    assert alerts == 1
    assert mock_conn.execute.called


@pytest.mark.asyncio
async def test_repeated_5xx_does_not_claim_compromise():
    mock_pool = MagicMock()
    mock_conn = MagicMock()

    mock_conn.fetch = AsyncMock(return_value=[{
        "client_ip": "192.168.1.200",
        "count": 15,
        "first_seen": datetime.now(timezone.utc),
        "last_seen": datetime.now(timezone.utc),
        "paths": ["/api/heavy-calculation"],
        "status_codes": [502, 504],
        "ids": [101, 102],
    }])
    mock_conn.fetchrow = AsyncMock(return_value=None)
    mock_conn.execute = AsyncMock()

    engine = DetectionEngine(pool=mock_pool, repeated_5xx_threshold=10)
    alerts = await engine.check_rule_repeated_5xx_errors(mock_conn)

    assert alerts == 1
    insert_call = mock_conn.execute.call_args[0]
    assert "REPEATED_SERVER_ERRORS" in insert_call[3]
    assert insert_call[4] == "medium"
    assert insert_call[5] == "medium"


@pytest.mark.asyncio
async def test_alert_deduplication_updates_existing_open_alert():
    mock_pool = MagicMock()
    mock_conn = MagicMock()

    mock_conn.fetchrow = AsyncMock(return_value={
        "alert_id": "ALERT-EXISTING-123",
        "event_count": 5,
        "evidence_ids": [1, 2],
        "paths_targeted": ["/.env"],
        "status_codes": [404],
    })
    mock_conn.execute = AsyncMock()

    engine = DetectionEngine(pool=mock_pool)
    alert_id = await engine._upsert_alert(
        conn=mock_conn,
        client_ip="1.2.3.4",
        rule_name="SENSITIVE_PATH_PROBE",
        severity="high",
        confidence="high",
        first_seen=datetime.now(timezone.utc),
        last_seen=datetime.now(timezone.utc),
        window_sec=600,
        event_count=2,
        paths=["/.git"],
        status_codes=[404],
        evidence_ids=[3, 4],
        details={"note": "updated probe"},
    )

    assert alert_id == "ALERT-EXISTING-123"
    update_call = mock_conn.execute.call_args[0]
    assert "UPDATE security_alerts" in update_call[0]
