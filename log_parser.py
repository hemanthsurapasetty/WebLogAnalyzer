"""
log_parser.py - Parse individual Nginx combined-format access-log lines.

This module is stateless: it converts one raw text line into a structured
dictionary, or returns None for malformed / empty input.

Privacy notes
-------------
- Query strings are stripped from paths before the record is returned.
  Sensitive URL parameters are therefore never persisted to CSV or reports.
- Only the first 120 characters of the User-Agent are stored.
- Referer headers are not stored.
"""

import re
from datetime import datetime
from typing import Optional
from urllib.parse import urlsplit

# Nginx combined log format:
# 127.0.0.1 - - [18/Oct/2026:11:01:06 +0530] "GET /login HTTP/1.1" 502 166 "-" "curl/8.5.0"
_LOG_PATTERN = re.compile(
    r'(\S+)'           # 1 - client IP
    r' \S+ \S+ '       # ident and auth-user (ignored)
    r'\[([^\]]+)\] '   # 2 - timestamp in brackets
    r'"(\S+) '         # 3 - HTTP method
    r'([^"]*?) '       # 4 - request target
    r'HTTP/[^"]+?" '   # HTTP version (consumed)
    r'(\d{3}) '        # 5 - status code
    r'(\S+) '          # 6 - response size or "-"
    r'"([^"]*)" '      # 7 - Referer (consumed, not stored)
    r'"([^"]*)"'       # 8 - User-Agent
)

_TIMESTAMP_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
_MAX_UA_CHARS = 120


def parse_line(raw_line: str) -> Optional[dict]:
    """
    Parse one Nginx access-log line.

    Returns a dict on success, or None for empty/malformed input.

    Returned fields
    ---------------
    source_ip      str
    event_time     datetime  (timezone-aware)
    method         str       (upper-cased)
    path           str       (query string stripped)
    status_code    int
    response_size  int | None
    user_agent     str       (max 120 characters)
    """
    line = raw_line.strip()
    if not line:
        return None

    match = _LOG_PATTERN.match(line)
    if not match:
        return None

    (
        ip_address,
        timestamp_text,
        method,
        request_target,
        status_text,
        size_text,
        _referer,
        user_agent_raw,
    ) = match.groups()

    # Reject lines with unparseable timestamps rather than crashing
    try:
        event_time = datetime.strptime(timestamp_text, _TIMESTAMP_FORMAT)
    except ValueError:
        return None

    # Strip query string so URL parameters are never persisted
    try:
        path = urlsplit(request_target).path or "/"
    except Exception:
        path = "/"

    # Response size may be "-" for unknown or chunked responses
    response_size: Optional[int] = None
    if size_text != "-":
        try:
            response_size = int(size_text)
        except ValueError:
            pass

    user_agent = (user_agent_raw or "")[:_MAX_UA_CHARS]

    return {
        "source_ip":     ip_address,
        "event_time":    event_time,
        "method":        method.upper(),
        "path":          path,
        "status_code":   int(status_text),
        "response_size": response_size,
        "user_agent":    user_agent,
    }
