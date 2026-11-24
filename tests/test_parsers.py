"""Unit tests for Nginx access and error log parsers."""

import pytest
from log_pipeline.access_parser import parse_access_line
from log_pipeline.error_parser import parse_error_line


def test_parse_access_line_standard_ipv4():
    raw = '192.168.1.100 - - [24/Nov/2026:10:15:30 +0000] "GET /index.html HTTP/1.1" 200 1024 "https://example.com" "Mozilla/5.0"'
    rec = parse_access_line(raw, file_identity="test_access", byte_offset=0)

    assert rec["parsed_status"] == "success"
    assert rec["client_ip"] == "192.168.1.100"
    assert rec["method"] == "GET"
    assert rec["request_path"] == "/index.html"
    assert rec["protocol"] == "HTTP/1.1"
    assert rec["status_code"] == 200
    assert rec["response_bytes"] == 1024
    assert rec["referrer"] == "https://example.com"
    assert rec["user_agent"] == "Mozilla/5.0"
    assert rec["file_identity"] == "test_access"
    assert rec["byte_offset"] == 0


def test_parse_access_line_ipv6():
    raw = '2001:0db8:85a3:0000:0000:8a2e:0370:7334 - - [24/Nov/2026:10:15:31 +0000] "POST /api/v1/login HTTP/2.0" 401 256 "-" "curl/7.81.0"'
    rec = parse_access_line(raw, file_identity="test_access", byte_offset=128)

    assert rec["parsed_status"] == "success"
    assert rec["client_ip"] == "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    assert rec["method"] == "POST"
    assert rec["request_path"] == "/api/v1/login"
    assert rec["status_code"] == 401
    assert rec["response_bytes"] == 256
    assert rec["referrer"] is None
    assert rec["user_agent"] == "curl/7.81.0"


def test_parse_access_line_missing_fields_and_dashes():
    raw = '10.0.0.5 - - [24/Nov/2026:10:15:32 +0000] "HEAD /health HTTP/1.1" 200 - "-" "-"'
    rec = parse_access_line(raw, file_identity="test_access", byte_offset=256)

    assert rec["parsed_status"] == "success"
    assert rec["response_bytes"] == 0
    assert rec["referrer"] is None
    assert rec["user_agent"] is None


def test_parse_access_line_malformed_preserves_raw():
    raw = 'CORRUPTED LINE WITHOUT PROPER STRUCTURE'
    rec = parse_access_line(raw, file_identity="test_access", byte_offset=384)

    assert rec["parsed_status"] == "failed"
    assert rec["parse_error"] is not None
    assert rec["raw_log"] == raw
    assert rec["byte_offset"] == 384


def test_parse_error_line_standard():
    raw = '2026/11/24 10:15:30 [error] 1234#0: *567 connect() failed (111: Connection refused), client: 192.168.1.50, server: example.com, request: "GET /.env HTTP/1.1"'
    rec = parse_error_line(raw, file_identity="test_error", byte_offset=0)

    assert rec["parsed_status"] == "success"
    assert rec["severity"] == "error"
    assert rec["process_id"] == 1234
    assert rec["connection_id"] == 567
    assert rec["client_ip"] == "192.168.1.50"
    assert "connect() failed" in rec["error_message"]
    assert rec["byte_offset"] == 0


def test_parse_error_line_without_client_ip():
    raw = '2026/11/24 10:15:31 [warn] 1234#0: an open socket #3 left in connection 2'
    rec = parse_error_line(raw, file_identity="test_error", byte_offset=120)

    assert rec["parsed_status"] == "success"
    assert rec["severity"] == "warn"
    assert rec["client_ip"] is None
    assert rec["process_id"] == 1234


def test_parse_error_line_malformed_preserves_raw():
    raw = 'NOT A VALID ERROR LINE'
    rec = parse_error_line(raw, file_identity="test_error", byte_offset=240)

    assert rec["parsed_status"] == "failed"
    assert rec["parse_error"] is not None
    assert rec["raw_log"] == raw
