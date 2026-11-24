"""Deterministic Python Security Detection Engine for Nginx logs stored in PostgreSQL."""

import os
import json
import uuid
import logging
import asyncio
from datetime import datetime, timezone, timedelta
from typing import Optional, Dict, Any, List
import asyncpg

logger = logging.getLogger("webloganalyzer.detection")

SENSITIVE_PATHS = [
    r"^/\.env.*$",
    r"^/\.git(/.*)?$",
    r"^/\.aws(/.*)?$",
    r"^/\.ssh(/.*)?$",
    r"^/wp-config\.php.*$",
    r"^/wp-admin(/.*)?$",
    r"^/wp-login\.php.*$",
    r"^/phpmyadmin(/.*)?$",
    r"^/pma(/.*)?$",
    r"^/admin(/.*)?$",
    r"^/etc/passwd.*$",
    r"^/proc/self/.*$",
    r".*\.(sql|bak|backup|old|tar|gz|zip)$",
    r".*\.\./.*",
]
SENSITIVE_PATH_PATTERN = "|".join(SENSITIVE_PATHS)

SQLI_PATTERNS = [
    r"(%27|'|--|%23|#)\s*",
    r"(union\s+select|order\s+by|insert\s+into|drop\s+table)",
    r"(or|and)\s+['\"]?[0-9]+['\"]?\s*=\s*['\"]?[0-9]+",
]
SQLI_PATTERN_SQL = "|".join(SQLI_PATTERNS)


class DetectionEngine:
    def __init__(
        self,
        pool: asyncpg.Pool,
        repeated_404_threshold: int = 20,
        repeated_404_window_sec: int = 300,
        high_rate_threshold: int = 100,
        high_rate_window_sec: int = 60,
        repeated_5xx_threshold: int = 10,
        repeated_5xx_window_sec: int = 300,
        alert_cooldown_sec: int = 600,
    ):
        self.pool = pool
        self.r404_thresh = repeated_404_threshold
        self.r404_window = repeated_404_window_sec
        self.rate_thresh = high_rate_threshold
        self.rate_window = high_rate_window_sec
        self.r5xx_thresh = repeated_5xx_threshold
        self.r5xx_window = repeated_5xx_window_sec
        self.cooldown_sec = alert_cooldown_sec

    async def _upsert_alert(
        self,
        conn: asyncpg.Connection,
        client_ip: Optional[str],
        rule_name: str,
        severity: str,
        confidence: str,
        first_seen: datetime,
        last_seen: datetime,
        window_sec: int,
        event_count: int,
        paths: List[str],
        status_codes: List[int],
        evidence_ids: List[int],
        details: Dict[str, Any],
        rule_version: str = "1.0",
    ) -> Optional[str]:
        cooldown_cutoff = datetime.now(timezone.utc) - timedelta(seconds=self.cooldown_sec)

        existing = await conn.fetchrow(
            """
            SELECT alert_id, event_count, evidence_ids, paths_targeted, status_codes
            FROM security_alerts
            WHERE rule_name = $1
              AND (client_ip = $2 OR (client_ip IS NULL AND $2 IS NULL))
              AND status = 'open'
              AND updated_at >= $3
            ORDER BY updated_at DESC
            LIMIT 1
            """,
            rule_name,
            client_ip,
            cooldown_cutoff,
        )

        if existing:
            alert_id = existing["alert_id"]
            merged_ids = list(set((existing["evidence_ids"] or []) + evidence_ids))[:100]
            merged_paths = list(set((existing["paths_targeted"] or []) + paths))[:50]
            merged_status = list(set((existing["status_codes"] or []) + status_codes))[:20]

            await conn.execute(
                """
                UPDATE security_alerts
                SET event_count = event_count + $1,
                    last_seen = $2,
                    paths_targeted = $3,
                    status_codes = $4,
                    evidence_ids = $5,
                    details = $6,
                    updated_at = NOW()
                WHERE alert_id = $7
                """,
                event_count,
                last_seen,
                merged_paths,
                merged_status,
                merged_ids,
                json.dumps(details),
                alert_id,
            )
            return alert_id
        else:
            alert_id = f"ALERT-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}"
            await conn.execute(
                """
                INSERT INTO security_alerts (
                    alert_id, client_ip, rule_name, severity, confidence,
                    first_seen, last_seen, window_seconds, event_count,
                    paths_targeted, status_codes, evidence_ids, rule_version,
                    details, status, created_at, updated_at
                ) VALUES (
                    $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'open', NOW(), NOW()
                )
                """,
                alert_id,
                client_ip,
                rule_name,
                severity,
                confidence,
                first_seen,
                last_seen,
                window_sec,
                event_count,
                paths[:50],
                status_codes[:20],
                evidence_ids[:100],
                rule_version,
                json.dumps(details),
            )
            logger.info(f"Generated new security alert: {alert_id} ({rule_name}) for IP {client_ip}")
            return alert_id

    async def check_rule_repeated_404s(self, conn: asyncpg.Connection) -> int:
        window_start = datetime.now(timezone.utc) - timedelta(seconds=self.r404_window)
        rows = await conn.fetch(
            """
            SELECT
                client_ip,
                COUNT(*) as count,
                MIN(timestamp) as first_seen,
                MAX(timestamp) as last_seen,
                array_agg(request_path) as paths,
                array_agg(id) as ids
            FROM access_logs
            WHERE status_code = 404
              AND timestamp >= $1
            GROUP BY client_ip
            HAVING COUNT(*) > $2
            """,
            window_start,
            self.r404_thresh,
        )

        alert_count = 0
        for r in rows:
            details = {
                "threshold": self.r404_thresh,
                "window_seconds": self.r404_window,
                "sample_paths": list(set(r["paths"]))[:10],
                "description": f"IP generated {r['count']} HTTP 404 responses in {self.r404_window}s, indicating potential directory busting or endpoint reconnaissance.",
            }
            await self._upsert_alert(
                conn=conn,
                client_ip=r["client_ip"],
                rule_name="REPEATED_404_ENUMERATION",
                severity="medium",
                confidence="high",
                first_seen=r["first_seen"],
                last_seen=r["last_seen"],
                window_sec=self.r404_window,
                event_count=r["count"],
                paths=list(set(r["paths"])),
                status_codes=[404],
                evidence_ids=r["ids"][:50],
                details=details,
            )
            alert_count += 1
        return alert_count

    async def check_rule_sensitive_path_probe(self, conn: asyncpg.Connection) -> int:
        window_start = datetime.now(timezone.utc) - timedelta(seconds=600)
        rows = await conn.fetch(
            """
            SELECT
                client_ip,
                COUNT(*) as count,
                MIN(timestamp) as first_seen,
                MAX(timestamp) as last_seen,
                array_agg(DISTINCT request_path) as paths,
                array_agg(DISTINCT status_code) as status_codes,
                array_agg(id) as ids
            FROM access_logs
            WHERE request_path ~* $1
              AND timestamp >= $2
            GROUP BY client_ip
            """,
            SENSITIVE_PATH_PATTERN,
            window_start,
        )

        alert_count = 0
        for r in rows:
            details = {
                "probed_paths": r["paths"],
                "description": f"Client IP requested sensitive administrative, backup, or configuration files ({len(r['paths'])} distinct paths).",
            }
            await self._upsert_alert(
                conn=conn,
                client_ip=r["client_ip"],
                rule_name="SENSITIVE_PATH_PROBE",
                severity="high",
                confidence="high",
                first_seen=r["first_seen"],
                last_seen=r["last_seen"],
                window_sec=600,
                event_count=r["count"],
                paths=r["paths"],
                status_codes=r["status_codes"],
                evidence_ids=r["ids"][:50],
                details=details,
            )
            alert_count += 1
        return alert_count

    async def check_rule_high_request_rate(self, conn: asyncpg.Connection) -> int:
        window_start = datetime.now(timezone.utc) - timedelta(seconds=self.rate_window)
        rows = await conn.fetch(
            """
            SELECT
                client_ip,
                COUNT(*) as count,
                MIN(timestamp) as first_seen,
                MAX(timestamp) as last_seen,
                array_agg(DISTINCT status_code) as status_codes,
                array_agg(id) as ids
            FROM access_logs
            WHERE timestamp >= $1
            GROUP BY client_ip
            HAVING COUNT(*) > $2
            """,
            window_start,
            self.rate_thresh,
        )

        alert_count = 0
        for r in rows:
            details = {
                "threshold": self.rate_thresh,
                "window_seconds": self.rate_window,
                "request_rate_per_sec": round(r["count"] / self.rate_window, 2),
                "description": f"Client IP issued {r['count']} requests within {self.rate_window}s, exceeding high request rate threshold.",
            }
            await self._upsert_alert(
                conn=conn,
                client_ip=r["client_ip"],
                rule_name="HIGH_REQUEST_RATE_FLOOD",
                severity="high",
                confidence="medium",
                first_seen=r["first_seen"],
                last_seen=r["last_seen"],
                window_sec=self.rate_window,
                event_count=r["count"],
                paths=[],
                status_codes=r["status_codes"],
                evidence_ids=r["ids"][:50],
                details=details,
            )
            alert_count += 1
        return alert_count

    async def check_rule_repeated_5xx_errors(self, conn: asyncpg.Connection) -> int:
        window_start = datetime.now(timezone.utc) - timedelta(seconds=self.r5xx_window)
        rows = await conn.fetch(
            """
            SELECT
                client_ip,
                COUNT(*) as count,
                MIN(timestamp) as first_seen,
                MAX(timestamp) as last_seen,
                array_agg(DISTINCT request_path) as paths,
                array_agg(DISTINCT status_code) as status_codes,
                array_agg(id) as ids
            FROM access_logs
            WHERE status_code >= 500
              AND timestamp >= $1
            GROUP BY client_ip
            HAVING COUNT(*) > $2
            """,
            window_start,
            self.r5xx_thresh,
        )

        alert_count = 0
        for r in rows:
            details = {
                "threshold": self.r5xx_thresh,
                "window_seconds": self.r5xx_window,
                "paths": r["paths"],
                "description": f"Server encountered {r['count']} 5xx server-side errors for IP {r['client_ip']} within {self.r5xx_window}s. Suggests service degradation or upstream vulnerability triggering.",
            }
            await self._upsert_alert(
                conn=conn,
                client_ip=r["client_ip"],
                rule_name="REPEATED_SERVER_ERRORS",
                severity="medium",
                confidence="medium",
                first_seen=r["first_seen"],
                last_seen=r["last_seen"],
                window_sec=self.r5xx_window,
                event_count=r["count"],
                paths=r["paths"],
                status_codes=r["status_codes"],
                evidence_ids=r["ids"][:50],
                details=details,
            )
            alert_count += 1
        return alert_count

    async def check_rule_sqli_probe(self, conn: asyncpg.Connection) -> int:
        window_start = datetime.now(timezone.utc) - timedelta(seconds=600)
        rows = await conn.fetch(
            """
            SELECT
                client_ip,
                COUNT(*) as count,
                MIN(timestamp) as first_seen,
                MAX(timestamp) as last_seen,
                array_agg(DISTINCT request_path) as paths,
                array_agg(DISTINCT status_code) as status_codes,
                array_agg(id) as ids
            FROM access_logs
            WHERE request_path ~* $1
              AND timestamp >= $2
            GROUP BY client_ip
            """,
            SQLI_PATTERN_SQL,
            window_start,
        )

        alert_count = 0
        for r in rows:
            details = {
                "detected_sqli_patterns": r["paths"],
                "note": "Low-confidence regex indicator. Does NOT prove successful SQL injection or database compromise.",
                "description": f"Client IP submitted requests containing classic SQL injection probe tokens ({len(r['paths'])} distinct queries).",
            }
            await self._upsert_alert(
                conn=conn,
                client_ip=r["client_ip"],
                rule_name="SUSPICIOUS_SQLI_PROBE",
                severity="medium",
                confidence="low",
                first_seen=r["first_seen"],
                last_seen=r["last_seen"],
                window_sec=600,
                event_count=r["count"],
                paths=r["paths"],
                status_codes=r["status_codes"],
                evidence_ids=r["ids"][:50],
                details=details,
            )
            alert_count += 1
        return alert_count

    async def run_all_rules(self) -> Dict[str, int]:
        async with self.pool.acquire() as conn:
            r404 = await self.check_rule_repeated_404s(conn)
            sens = await self.check_rule_sensitive_path_probe(conn)
            rate = await self.check_rule_high_request_rate(conn)
            r5xx = await self.check_rule_repeated_5xx_errors(conn)
            sqli = await self.check_rule_sqli_probe(conn)

            results = {
                "repeated_404_alerts": r404,
                "sensitive_path_alerts": sens,
                "high_rate_alerts": rate,
                "server_error_alerts": r5xx,
                "sqli_probe_alerts": sqli,
                "total_alerts": r404 + sens + rate + r5xx + sqli,
            }
            if results["total_alerts"] > 0:
                logger.info(f"Detection engine run complete: {results}")
            return results

    async def run_loop(self, interval_sec: float = 60.0) -> None:
        logger.info(f"Starting detection engine loop (interval: {interval_sec}s)...")
        while True:
            try:
                await self.run_all_rules()
            except Exception as exc:
                logger.error(f"Error in detection engine run: {exc}", exc_info=True)
            await asyncio.sleep(interval_sec)
