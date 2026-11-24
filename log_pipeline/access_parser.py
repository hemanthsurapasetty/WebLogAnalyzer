"""Nginx Combined Access Log Parser with robust IPv4, IPv6, and error resilience."""

import re
from datetime import datetime
from typing import Optional, Dict, Any

ACCESS_REGEX = re.compile(
    r'^(?P<client_ip>\S+)\s+'                         # client IP (IPv4 or IPv6 or hostname)
    r'(?P<ident>\S+)\s+'                             # identd remote logname (usually -)
    r'(?P<auth_user>\S+)\s+'                         # remote user (usually -)
    r'\[(?P<time_local>[^\]]+)\]\s+'                 # [timestamp +offset]
    r'"(?P<request>[^"]*)"\s+'                       # "METHOD /path HTTP/x.x" or malformed
    r'(?P<status>\d{3})\s+'                          # HTTP status code
    r'(?P<bytes>\d+|-)\s+'                           # body bytes sent or -
    r'"(?P<referrer>[^"]*)"\s+'                      # "Referer"
    r'"(?P<user_agent>[^"]*)"'                       # "User-Agent"
)

NGINX_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_access_line(
    raw_line: str,
    file_identity: str,
    byte_offset: int,
) -> Dict[str, Any]:
    line_clean = raw_line.rstrip("\r\n")
    match = ACCESS_REGEX.match(line_clean)

    if not match:
        ip_guess = line_clean.split()[0] if line_clean.strip() else "0.0.0.0"
        return {
            "client_ip": ip_guess,
            "timestamp": datetime.now().astimezone(),
            "method": None,
            "request_path": None,
            "protocol": None,
            "status_code": None,
            "response_bytes": None,
            "referrer": None,
            "user_agent": None,
            "raw_log": line_clean,
            "parsed_status": "failed",
            "parse_error": "Line did not match standard Nginx combined log format",
            "file_identity": file_identity,
            "byte_offset": byte_offset,
        }

    groups = match.groupdict()

    req = groups["request"].strip()
    req_parts = req.split()
    method = None
    path = None
    protocol = None

    if len(req_parts) == 3:
        method, path, protocol = req_parts
    elif len(req_parts) == 2:
        method, path = req_parts
    elif len(req_parts) == 1 and req_parts[0]:
        method = req_parts[0]

    raw_time = groups["time_local"]
    try:
        dt = datetime.strptime(raw_time, NGINX_TIME_FORMAT)
    except Exception:
        dt = datetime.now().astimezone()

    status_code = int(groups["status"])
    resp_bytes = int(groups["bytes"]) if groups["bytes"] != "-" else 0

    referrer = groups["referrer"] if groups["referrer"] != "-" else None
    user_agent = groups["user_agent"] if groups["user_agent"] != "-" else None
    client_ip = groups["client_ip"]

    return {
        "client_ip": client_ip,
        "timestamp": dt,
        "method": method,
        "request_path": path,
        "protocol": protocol,
        "status_code": status_code,
        "response_bytes": resp_bytes,
        "referrer": referrer,
        "user_agent": user_agent,
        "raw_log": line_clean,
        "parsed_status": "success",
        "parse_error": None,
        "file_identity": file_identity,
        "byte_offset": byte_offset,
    }
