"""Nginx Error Log Parser with support for multiple severity levels and client IPs."""

import re
from datetime import datetime
from typing import Optional, Dict, Any

ERROR_REGEX = re.compile(
    r'^(?P<time>\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})\s+'           # YYYY/MM/DD HH:MM:SS
    r'\[(?P<severity>[a-z]+)\]\s+'                                  # [error|warn|crit|alert|emerg|notice|info]
    r'(?P<pid>\d+)#(?P<tid>\d+):\s+'                               # pid#tid:
    r'(?:\*(?P<cid>\d+)\s+)?'                                       # optional *cid
    r'(?P<message>.*)$'                                             # rest of line
)

CLIENT_IP_REGEX = re.compile(r',\s*client:\s*(?P<client_ip>[^,]+)')
NGINX_ERROR_TIME_FORMAT = "%Y/%m/%d %H:%M:%S"


def parse_error_line(
    raw_line: str,
    file_identity: str,
    byte_offset: int,
) -> Dict[str, Any]:
    line_clean = raw_line.rstrip("\r\n")
    match = ERROR_REGEX.match(line_clean)

    if not match:
        return {
            "client_ip": None,
            "timestamp": datetime.now().astimezone(),
            "severity": "error",
            "process_id": None,
            "connection_id": None,
            "error_message": line_clean,
            "raw_log": line_clean,
            "parsed_status": "failed",
            "parse_error": "Line did not match standard Nginx error log format",
            "file_identity": file_identity,
            "byte_offset": byte_offset,
        }

    groups = match.groupdict()

    raw_time = groups["time"]
    try:
        dt = datetime.strptime(raw_time, NGINX_ERROR_TIME_FORMAT).astimezone()
    except Exception:
        dt = datetime.now().astimezone()

    severity = groups["severity"].lower()
    pid = int(groups["pid"]) if groups["pid"] else None
    cid = int(groups["cid"]) if groups.get("cid") else None
    full_message = groups["message"].strip()

    ip_match = CLIENT_IP_REGEX.search(full_message)
    client_ip = ip_match.group("client_ip").strip() if ip_match else None

    return {
        "client_ip": client_ip,
        "timestamp": dt,
        "severity": severity,
        "process_id": pid,
        "connection_id": cid,
        "error_message": full_message,
        "raw_log": line_clean,
        "parsed_status": "success",
        "parse_error": None,
        "file_identity": file_identity,
        "byte_offset": byte_offset,
    }
