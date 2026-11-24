"""Database connection and lifecycle management for WebLogAnalyzer."""

import os
import logging
from pathlib import Path
from typing import Optional
import asyncpg
from dotenv import load_dotenv

logger = logging.getLogger("webloganalyzer.db")
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

_POOL: Optional[asyncpg.Pool] = None


def get_database_url() -> str:
    url = os.getenv("DATABASE_URL")
    if not url:
        raise ValueError(
            "DATABASE_URL environment variable is not configured. "
            "Please set DATABASE_URL=postgresql://user:password@host:port/dbname in .env"
        )
    return url


async def init_pool(
    dsn: Optional[str] = None,
    min_size: int = 2,
    max_size: int = 10,
    timeout: float = 30.0,
) -> asyncpg.Pool:
    global _POOL
    if _POOL is not None and not _POOL._closed:
        return _POOL

    url = dsn or get_database_url()
    logger.info("Initializing PostgreSQL connection pool...")
    _POOL = await asyncpg.create_pool(
        dsn=url,
        min_size=min_size,
        max_size=max_size,
        timeout=timeout,
    )
    logger.info("PostgreSQL connection pool initialized.")
    return _POOL


async def get_pool() -> asyncpg.Pool:
    global _POOL
    if _POOL is None or _POOL._closed:
        return await init_pool()
    return _POOL


async def close_pool() -> None:
    global _POOL
    if _POOL is not None and not _POOL._closed:
        logger.info("Closing PostgreSQL connection pool...")
        await _POOL.close()
        _POOL = None
        logger.info("PostgreSQL connection pool closed.")


async def init_db(pool: Optional[asyncpg.Pool] = None) -> None:
    p = pool or await get_pool()
    schema_path = Path(__file__).resolve().parent / "schema.sql"
    if not schema_path.exists():
        raise FileNotFoundError(f"Schema file not found at {schema_path}")

    sql = schema_path.read_text(encoding="utf-8")
    async with p.acquire() as conn:
        logger.info("Executing database schema migration...")
        await conn.execute(sql)
        logger.info("Database schema initialized successfully.")
