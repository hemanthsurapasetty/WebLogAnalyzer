"""Robust Nginx Log Collector with rotation detection, inode tracking, and transactional checkpointing."""

import os
import sys
import logging
import asyncio
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple
import asyncpg

from log_pipeline.access_parser import parse_access_line
from log_pipeline.error_parser import parse_error_line

logger = logging.getLogger("webloganalyzer.collector")


def get_file_identity(file_path: Path) -> Tuple[int, int, str]:
    stat = file_path.stat()
    dev = stat.st_dev
    ino = stat.st_ino
    identity_str = f"dev:{dev}_ino:{ino}_{file_path.name}"
    return dev, ino, identity_str


class LogCollector:
    def __init__(
        self,
        access_log_path: Path,
        error_log_path: Path,
        pool: asyncpg.Pool,
        batch_size: int = 500,
    ):
        self.access_log_path = Path(access_log_path)
        self.error_log_path = Path(error_log_path)
        self.pool = pool
        self.batch_size = batch_size
        self._running = False

    async def _get_collector_state(self, conn: asyncpg.Connection, log_type: str) -> Optional[Dict[str, Any]]:
        row = await conn.fetchrow(
            """
            SELECT log_type, file_path, file_identity, last_offset, last_inode, last_device
            FROM collector_state
            WHERE log_type = $1
            """,
            log_type,
        )
        return dict(row) if row else None

    async def _update_collector_state(
        self,
        conn: asyncpg.Connection,
        log_type: str,
        file_path: str,
        file_identity: str,
        last_offset: int,
        last_inode: int,
        last_device: int,
    ) -> None:
        await conn.execute(
            """
            INSERT INTO collector_state (log_type, file_path, file_identity, last_offset, last_inode, last_device, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, NOW())
            ON CONFLICT (log_type) DO UPDATE SET
                file_path = EXCLUDED.file_path,
                file_identity = EXCLUDED.file_identity,
                last_offset = EXCLUDED.last_offset,
                last_inode = EXCLUDED.last_inode,
                last_device = EXCLUDED.last_device,
                updated_at = NOW()
            """,
            log_type,
            file_path,
            file_identity,
            last_offset,
            last_inode,
            last_device,
        )

    async def process_log_file(self, log_type: str, file_path: Path) -> int:
        if not file_path.exists():
            logger.debug(f"{log_type} file does not exist at {file_path}, skipping.")
            return 0

        try:
            current_dev, current_ino, current_identity = get_file_identity(file_path)
            file_size = file_path.stat().st_size
        except Exception as exc:
            logger.error(f"Error accessing stat for {file_path}: {exc}")
            return 0

        async with self.pool.acquire() as conn:
            state = await self._get_collector_state(conn, log_type)

            start_offset = 0
            if state:
                saved_inode = state["last_inode"]
                saved_dev = state["last_device"]
                saved_offset = state["last_offset"]

                if saved_inode == current_ino and saved_dev == current_dev:
                    if file_size < saved_offset:
                        logger.warning(
                            f"File {file_path} truncated (size {file_size} < saved offset {saved_offset}). Resetting to 0."
                        )
                        start_offset = 0
                    else:
                        start_offset = saved_offset
                else:
                    logger.info(
                        f"Log rotation detected for {log_type} (inode changed from {saved_inode} to {current_ino}). Resetting offset to 0."
                    )
                    start_offset = 0

            if start_offset >= file_size:
                return 0

            records_to_insert = []
            new_offset = start_offset

            with open(file_path, "rb") as f:
                f.seek(start_offset)

                while True:
                    line_start_offset = f.tell()
                    raw_bytes = f.readline()
                    if not raw_bytes:
                        break

                    if not raw_bytes.endswith(b"\n") and f.tell() == file_size:
                        logger.debug("Partial line encountered at EOF, waiting for complete line.")
                        break

                    try:
                        raw_line = raw_bytes.decode("utf-8", errors="replace")
                    except Exception:
                        raw_line = str(raw_bytes)

                    if log_type == "access":
                        record = parse_access_line(raw_line, current_identity, line_start_offset)
                    else:
                        record = parse_error_line(raw_line, current_identity, line_start_offset)

                    records_to_insert.append(record)
                    new_offset = f.tell()

                    if len(records_to_insert) >= self.batch_size:
                        await self._insert_batch_and_checkpoint(
                            conn, log_type, str(file_path), current_identity, current_ino, current_dev,
                            records_to_insert, new_offset
                        )
                        records_to_insert = []

            if records_to_insert or new_offset != start_offset:
                await self._insert_batch_and_checkpoint(
                    conn, log_type, str(file_path), current_identity, current_ino, current_dev,
                    records_to_insert, new_offset
                )

            return len(records_to_insert)

    async def _insert_batch_and_checkpoint(
        self,
        conn: asyncpg.Connection,
        log_type: str,
        file_path: str,
        file_identity: str,
        inode: int,
        device: int,
        records: List[Dict[str, Any]],
        new_offset: int,
    ) -> None:
        async with conn.transaction():
            if records:
                if log_type == "access":
                    await conn.executemany(
                        """
                        INSERT INTO access_logs (
                            client_ip, timestamp, method, request_path, protocol,
                            status_code, response_bytes, referrer, user_agent,
                            raw_log, parsed_status, parse_error, file_identity, byte_offset
                        ) VALUES (
                            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14
                        )
                        ON CONFLICT (file_identity, byte_offset) DO NOTHING
                        """,
                        [
                            (
                                r["client_ip"], r["timestamp"], r["method"], r["request_path"], r["protocol"],
                                r["status_code"], r["response_bytes"], r["referrer"], r["user_agent"],
                                r["raw_log"], r["parsed_status"], r["parse_error"], r["file_identity"], r["byte_offset"]
                            )
                            for r in records
                        ],
                    )
                else:
                    await conn.executemany(
                        """
                        INSERT INTO error_logs (
                            client_ip, timestamp, severity, process_id, connection_id,
                            error_message, raw_log, parsed_status, parse_error, file_identity, byte_offset
                        ) VALUES (
                            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
                        )
                        ON CONFLICT (file_identity, byte_offset) DO NOTHING
                        """,
                        [
                            (
                                r["client_ip"], r["timestamp"], r["severity"], r["process_id"], r["connection_id"],
                                r["error_message"], r["raw_log"], r["parsed_status"], r["parse_error"],
                                r["file_identity"], r["byte_offset"]
                            )
                            for r in records
                        ],
                    )

            await self._update_collector_state(
                conn, log_type, file_path, file_identity, new_offset, inode, device
            )

    async def run_once(self) -> Dict[str, int]:
        access_count = await self.process_log_file("access", self.access_log_path)
        error_count = await self.process_log_file("error", self.error_log_path)
        return {"access_ingested": access_count, "error_ingested": error_count}

    async def run_loop(self, poll_interval: float = 5.0) -> None:
        self._running = True
        logger.info(f"Starting log collection loop (interval: {poll_interval}s)...")
        while self._running:
            try:
                counts = await self.run_once()
                if counts["access_ingested"] > 0 or counts["error_ingested"] > 0:
                    logger.info(f"Ingestion pass: {counts}")
            except Exception as exc:
                logger.error(f"Error during collection pass: {exc}", exc_info=True)
            await asyncio.sleep(poll_interval)

    def stop(self) -> None:
        self._running = False
