"""
feature_extractor.py - Rolling-window metrics and suspicious-indicator logic.

Design: independent window calculations
----------------------------------------
Each source IP's events are stored in a single deque, ordered oldest-to-newest,
trimmed to the longest configured window (300 s by default).

When computing metrics for a shorter window (10 s or 60 s), the deque is NOT
mutated.  Only events whose timestamp falls inside that window are counted.
This means:
  - Computing the 10 s window never discards events the 60 s window needs.
  - Computing the 60 s window never discards events the 300 s window needs.

This is a deliberate fix over approaches that pop() events per-window
(see baseline_collector.py, which has this bug).

Incomplete-window transparency
-------------------------------
If the session has been running for less time than a window's duration, the
window_is_complete flag is set to False so callers can annotate that caveat
in reports.
"""

from collections import deque, defaultdict
from typing import Optional

import config


class WindowState:
    """Maintains the rolling event history for one source IP."""

    # Retain events up to the longest configured window
    _MAX_WINDOW: int = max(config.WINDOWS.values())

    def __init__(self) -> None:
        # Elements: (timestamp_float, method: str, path: str, status_code: int)
        self._events: deque = deque()

    def add_event(
        self, timestamp: float, method: str, path: str, status_code: int
    ) -> None:
        """Append a new event and evict entries older than MAX_WINDOW."""
        self._events.append((timestamp, method, path, status_code))
        cutoff = timestamp - self._MAX_WINDOW
        while self._events and self._events[0][0] < cutoff:
            self._events.popleft()

    def compute(
        self,
        window_seconds: int,
        current_timestamp: float,
        session_start_timestamp: float,
    ) -> Optional[dict]:
        """
        Return metrics for the given window without modifying the deque.

        Returns None when no events fall inside this window.

        Returned fields
        ---------------
        window_is_complete      bool
        request_count           int
        requests_per_second     float
        failed_4xx_count        int
        failure_ratio           float
        server_error_5xx_count  int
        unique_paths            int
        unique_failed_paths     int
        unique_methods          int
        """
        cutoff = current_timestamp - window_seconds

        # Build window view without mutating the shared deque
        window_events = [e for e in self._events if e[0] > cutoff]

        if not window_events:
            return None

        # Is the observation period complete?
        elapsed = current_timestamp - session_start_timestamp
        window_is_complete = elapsed >= window_seconds

        methods: set = set()
        paths: set = set()
        failed_paths: set = set()
        failed_4xx: int = 0
        errors_5xx: int = 0

        for _ts, method, path, status in window_events:
            methods.add(method)
            paths.add(path)
            if 400 <= status <= 499:
                failed_4xx += 1
                failed_paths.add(path)
            elif 500 <= status <= 599:
                errors_5xx += 1

        total = len(window_events)

        return {
            "window_is_complete":     window_is_complete,
            "request_count":          total,
            "requests_per_second":    round(total / window_seconds, 4),
            "failed_4xx_count":       failed_4xx,
            "failure_ratio":          round(failed_4xx / total, 4),
            "server_error_5xx_count": errors_5xx,
            "unique_paths":           len(paths),
            "unique_failed_paths":    len(failed_paths),
            "unique_methods":         len(methods),
        }


class FeatureExtractor:
    """Manages a WindowState for every source IP seen during a session."""

    def __init__(self, session_start_timestamp: float) -> None:
        self._states: dict = defaultdict(WindowState)
        self._session_start: float = session_start_timestamp

    def process(
        self,
        ip: str,
        timestamp: float,
        method: str,
        path: str,
        status_code: int,
    ) -> dict:
        """
        Record a new event for *ip* and return metrics for every configured
        window.  The returned dict maps window names (e.g. "10s") to either
        a metrics dict or None when no events exist in that window.
        """
        state = self._states[ip]
        state.add_event(timestamp, method, path, status_code)

        return {
            window_name: state.compute(seconds, timestamp, self._session_start)
            for window_name, seconds in config.WINDOWS.items()
        }


def identify_indicators(
    ip: str,
    features_by_window: dict,
) -> list:
    """
    Examine per-window metrics for one IP and return a list of suspicious
    indicator dicts.

    Each indicator includes:
    - The indicator type (string label)
    - The measured value
    - The threshold that was exceeded
    - The window name and whether it was complete
    - A plain-English note explaining what the indicator means

    Indicators are observations, not conclusions.
    """
    indicators = []

    for window_name, features in features_by_window.items():
        if features is None:
            continue

        rps           = features["requests_per_second"]
        req_count     = features["request_count"]
        failure_ratio = features["failure_ratio"]
        unique_paths  = features["unique_paths"]
        failed_paths  = features["unique_failed_paths"]
        complete      = features["window_is_complete"]

        # ── High request rate / burst ──────────────────────────────────────
        burst_threshold = config.BURST_RPS_THRESHOLD.get(window_name)
        if burst_threshold is not None and rps > burst_threshold:
            indicators.append({
                "indicator":          "high_request_rate",
                "source_ip":          ip,
                "window":             window_name,
                "measured_rps":       rps,
                "threshold_rps":      burst_threshold,
                "request_count":      req_count,
                "window_is_complete": complete,
                "note": (
                    "Request rate exceeded the configured threshold. "
                    "Could reflect automation, web crawling, DDoS, "
                    "or simply high legitimate load."
                ),
            })

        # ── Repeated failures ──────────────────────────────────────────────
        if (
            req_count >= config.MIN_REQUESTS_FOR_RATIO
            and failure_ratio > config.FAILURE_RATIO_THRESHOLD
        ):
            indicators.append({
                "indicator":          "high_failure_ratio",
                "source_ip":          ip,
                "window":             window_name,
                "failure_ratio":      failure_ratio,
                "threshold_ratio":    config.FAILURE_RATIO_THRESHOLD,
                "failed_4xx_count":   features["failed_4xx_count"],
                "request_count":      req_count,
                "window_is_complete": complete,
                "note": (
                    "High proportion of 4xx responses. "
                    "May indicate a misconfigured client, path probing, "
                    "or repeated failed authentication attempts."
                ),
            })

        # ── Path scanning (total distinct paths) ──────────────────────────
        path_threshold = config.PATH_SCAN_THRESHOLD.get(window_name)
        if path_threshold is not None and unique_paths > path_threshold:
            indicators.append({
                "indicator":          "path_scanning",
                "source_ip":          ip,
                "window":             window_name,
                "unique_paths":       unique_paths,
                "threshold":          path_threshold,
                "window_is_complete": complete,
                "note": (
                    "Large number of distinct paths requested. "
                    "Could indicate directory enumeration, web crawling, "
                    "or an automated scanner."
                ),
            })

        # ── Failed path scanning ───────────────────────────────────────────
        failed_path_threshold = config.FAILED_PATH_SCAN_THRESHOLD.get(window_name)
        if (
            failed_path_threshold is not None
            and failed_paths > failed_path_threshold
        ):
            indicators.append({
                "indicator":           "failed_path_scanning",
                "source_ip":           ip,
                "window":              window_name,
                "unique_failed_paths": failed_paths,
                "threshold":           failed_path_threshold,
                "window_is_complete":  complete,
                "note": (
                    "Many distinct paths returned 4xx errors. "
                    "Consistent with automated path probing or scanner tools."
                ),
            })

    return indicators
