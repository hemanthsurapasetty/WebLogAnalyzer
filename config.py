"""
config.py - Configuration for the Web Log Analyzer.

Edit the constants here to change log paths, output directories,
rolling-window sizes, and suspicious-indicator thresholds.
No other source file contains hard-coded paths or threshold values.
"""
from pathlib import Path

# Log sources  (read-only; this project never writes to these files)
LOG_FILE_LIVE = Path("/var/log/nginx/access.log")
LOG_FILE_HISTORICAL = Path("/var/log/nginx/access.log.1")

# Output directories  (all output stays inside this project)
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"

# Rolling-window sizes in seconds.
# Each window is calculated independently; computing the 10 s window
# never discards events that the 60 s or 300 s windows still need.
WINDOWS = {
    "10s":  10,
    "60s":  60,
    "300s": 300,
}

# Requests per second above which a burst indicator is raised
BURST_RPS_THRESHOLD = {
    "10s":  5.0,
    "60s":  2.0,
    "300s": 0.5,
}

# Fraction of 4xx responses above which repeated-failure is flagged
FAILURE_RATIO_THRESHOLD = 0.5

# Minimum total requests before the failure ratio is evaluated
MIN_REQUESTS_FOR_RATIO = 5

# Distinct paths in a window above which path-scanning is flagged
PATH_SCAN_THRESHOLD = {
    "10s":  10,
    "60s":  20,
    "300s": 40,
}

# Distinct failed (4xx) paths above which failed-path scanning is flagged
FAILED_PATH_SCAN_THRESHOLD = {
    "10s":  5,
    "60s":  10,
    "300s": 20,
}

# CSV columns written to data/
CSV_FIELDS = [
    "session_id",
    "event_time",
    "processed_time",
    "source_ip",
    "method",
    "path",
    "status_code",
    "response_size",
    "user_agent_snippet",
    "window",
    "window_seconds",
    "window_is_complete",
    "request_count",
    "requests_per_second",
    "failed_4xx_count",
    "failure_ratio",
    "server_error_5xx_count",
    "unique_paths",
    "unique_failed_paths",
    "unique_methods",
]
