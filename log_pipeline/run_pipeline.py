"""Entry point for running the continuous Nginx log ingestion pipeline."""

import os
import signal
import asyncio
import logging
from pathlib import Path
from dotenv import load_dotenv

from db.connection import init_pool, close_pool, init_db
from log_pipeline.log_collector import LogCollector

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("webloganalyzer.pipeline")
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

DEFAULT_ACCESS_LOG = Path(os.getenv("NGINX_ACCESS_LOG", "/var/log/nginx/access.log"))
DEFAULT_ERROR_LOG = Path(os.getenv("NGINX_ERROR_LOG", "/var/log/nginx/error.log"))
POLL_INTERVAL = float(os.getenv("COLLECTION_INTERVAL", "5.0"))


async def main() -> None:
    logger.info("Initializing WebLogAnalyzer Log Pipeline...")
    pool = await init_pool()
    await init_db(pool)

    collector = LogCollector(
        access_log_path=DEFAULT_ACCESS_LOG,
        error_log_path=DEFAULT_ERROR_LOG,
        pool=pool,
    )

    loop = asyncio.get_running_loop()

    def handle_exit():
        logger.info("Shutdown signal received, stopping collector...")
        collector.stop()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, handle_exit)
        except NotImplementedError:
            pass

    try:
        await collector.run_loop(poll_interval=POLL_INTERVAL)
    finally:
        await close_pool()
        logger.info("Log Pipeline shut down cleanly.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
