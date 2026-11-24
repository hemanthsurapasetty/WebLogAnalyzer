"""Unit tests for LogCollector logic including partial lines, rotation, and mock DB transactions."""

import pytest
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
from log_pipeline.log_collector import LogCollector, get_file_identity


class MockTransaction:
    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        return None


@pytest.mark.asyncio
async def test_file_identity_generation(tmp_path: Path):
    sample_file = tmp_path / "test.log"
    sample_file.write_text("sample content\n")
    dev, ino, ident = get_file_identity(sample_file)

    assert dev > 0 or dev == 0
    assert ino > 0
    assert f"dev:{dev}_ino:{ino}_test.log" == ident


@pytest.mark.asyncio
async def test_collector_partial_line_handling(tmp_path: Path):
    access_file = tmp_path / "access.log"
    error_file = tmp_path / "error.log"

    access_file.write_bytes(
        b'192.168.1.1 - - [24/Nov/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "-"\n'
        b'192.168.1.2 - - [24/Nov/2026:10:00:01 +0000] "GET /partial'
    )
    error_file.write_text("")

    mock_pool = MagicMock()
    mock_conn = MagicMock()
    mock_conn.fetchrow = AsyncMock(return_value=None)
    mock_conn.executemany = AsyncMock()
    mock_conn.execute = AsyncMock()
    mock_conn.transaction = MagicMock(return_value=MockTransaction())

    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock()

    collector = LogCollector(access_file, error_file, mock_pool)
    count = await collector.process_log_file("access", access_file)

    assert count == 1
    assert mock_conn.executemany.called


@pytest.mark.asyncio
async def test_collector_rotation_detection(tmp_path: Path):
    access_file = tmp_path / "access.log"
    error_file = tmp_path / "error.log"
    error_file.write_text("")

    access_file.write_text('192.168.1.1 - - [24/Nov/2026:10:00:00 +0000] "GET /old HTTP/1.1" 200 100 "-" "-"\n')
    dev1, ino1, _ = get_file_identity(access_file)

    mock_pool = MagicMock()
    mock_conn = MagicMock()
    mock_conn.fetchrow = AsyncMock(return_value={
        "log_type": "access",
        "file_path": str(access_file),
        "file_identity": "old_ident",
        "last_offset": 5000,
        "last_inode": ino1 + 9999,
        "last_device": dev1,
    })
    mock_conn.executemany = AsyncMock()
    mock_conn.execute = AsyncMock()
    mock_conn.transaction = MagicMock(return_value=MockTransaction())

    mock_pool.acquire.return_value.__aenter__ = AsyncMock(return_value=mock_conn)
    mock_pool.acquire.return_value.__aexit__ = AsyncMock()

    collector = LogCollector(access_file, error_file, mock_pool)
    count = await collector.process_log_file("access", access_file)

    assert count == 1
    assert mock_conn.executemany.called
