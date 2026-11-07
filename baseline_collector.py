
import csv
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

LOG_FILE = "/var/log/nginx/access.log"
OUTPUT_FILE = "/tmp/nginx_baseline_observations.csv"

# Rolling windows, in seconds
WINDOWS = {
    "10s": 10,
    "60s": 60,
    "300s": 300,
}

# Standard Nginx combined access-log format
LOG_PATTERN = re.compile(
    r'(\S+) \S+ \S+ '
    r'\[([^\]]+)\] '
    r'"(\S+) ([^"]*?) HTTP/[^"]+" '
    r'(\d{3}) \S+ '
    r'"([^"]*)" "([^"]*)"'
)

CSV_FIELDS = [
    "event_time",
    "processed_time",
    "source_ip",
    "method",
    "path",
    "status_code",
    "window",
    "window_seconds",
    "request_count",
    "requests_per_second",
    "failed_4xx_count",
    "failure_ratio",
    "unique_paths",
    "unique_failed_paths",
    "unique_methods",
    "server_error_5xx_count",
]

# Recent requests grouped by source IP.
# Each entry: (event_timestamp, method, path, status_code)
recent_requests = defaultdict(deque)


def parse_log_line(line):
    """Convert one Nginx log line into structured fields."""

    match = LOG_PATTERN.match(line)

    if not match:
        return None

    ip_address = match.group(1)
    timestamp_text = match.group(2)
    method = match.group(3)
    request_target = match.group(4)
    status_code = int(match.group(5))

    try:
        event_time = datetime.strptime(
            timestamp_text,
            "%d/%b/%Y:%H:%M:%S %z"
        )
    except ValueError:
        return None

    # Remove query parameters for path-diversity calculations.
    # The original query string is not stored in the CSV.
    path = urlsplit(request_target).path or "/"

    return {
        "source_ip": ip_address,
        "event_time": event_time,
        "method": method,
        "path": path,
        "status_code": status_code,
    }


def calculate_features(requests, current_time, window_seconds):
    """Calculate measurements for one IP and one time window."""

    cutoff = current_time - window_seconds

    # Discard events older than the current window.
    while requests and requests[0][0] < cutoff:
        requests.popleft()

    # Do not calculate ratios or rates without observations.
    if not requests:
        return None

    methods = set()
    paths = set()
    failed_paths = set()

    failed_4xx = 0
    server_errors_5xx = 0

    for timestamp, method, path, status in requests:
        methods.add(method)
        paths.add(path)

        if 400 <= status <= 499:
            failed_4xx += 1
            failed_paths.add(path)

        elif 500 <= status <= 599:
            server_errors_5xx += 1

    total_requests = len(requests)

    return {
        "request_count": total_requests,
        "requests_per_second": round(
            total_requests / window_seconds, 4
        ),
        "failed_4xx_count": failed_4xx,
        "failure_ratio": round(
            failed_4xx / total_requests, 4
        ),
        "unique_paths": len(paths),
        "unique_failed_paths": len(failed_paths),
        "unique_methods": len(methods),
        "server_error_5xx_count": server_errors_5xx,
    }


def main():
    print("=" * 55)
    print("       NGINX BASELINE COLLECTOR")
    print("=" * 55)
    print("Reading:", LOG_FILE)
    print("Saving observations to:", OUTPUT_FILE)
    print("Windows:", ", ".join(WINDOWS))
    print("\nBaseline mode: no threat alerts or blocking.")
    print("Waiting for new log entries. Press Ctrl+C to stop.\n")

    output_path = Path(OUTPUT_FILE)

    try:
        # Append mode preserves observations from previous runs.
        with open(
            LOG_FILE, "r", encoding="utf-8", errors="replace"
        ) as logfile, open(
            output_path, "a", newline="", encoding="utf-8"
        ) as output_file:

            writer = csv.DictWriter(
                output_file,
                fieldnames=CSV_FIELDS
            )

            if output_file.tell() == 0:
                writer.writeheader()
                output_file.flush()

            # Monitor only new entries.
            logfile.seek(0, 2)

            processed = 0
            last_report = time.monotonic()

            while True:
                line = logfile.readline()

                if not line:
                    time.sleep(0.2)
                    continue

                record = parse_log_line(line.strip())

                if record is None:
                    print("Skipped an unrecognized log entry.")
                    continue

                processed += 1

                ip_address = record["source_ip"]
                event_time = record["event_time"]
                event_timestamp = event_time.timestamp()
                method = record["method"]
                path = record["path"]
                status_code = record["status_code"]

                processed_time = datetime.now(
                    timezone.utc
                ).isoformat()

                # Add the current event to this IP's history.
                requests = recent_requests[ip_address]
                requests.append((
                    event_timestamp,
                    method,
                    path,
                    status_code,
                ))

                # The largest window determines how much
                # history we need to retain.
                max_window = max(WINDOWS.values())
                cutoff = event_timestamp - max_window

                while requests and requests[0][0] < cutoff:
                    requests.popleft()

                # Record one feature snapshot per IP,
                # per window, for every processed request.
                for window_name, seconds in WINDOWS.items():
                    features = calculate_features(
                        requests,
                        event_timestamp,
                        seconds,
                    )

                    if features is None:
                        continue

                    row = {
                        "event_time": event_time.isoformat(),
                        "processed_time": processed_time,
                        "source_ip": ip_address,
                        "method": method,
                        "path": path,
                        "status_code": status_code,
                        "window": window_name,
                        "window_seconds": seconds,
                        **features,
                    }

                    writer.writerow(row)

                # Make observations available immediately.
                output_file.flush()

                print(
                    f"[{event_time.strftime('%H:%M:%S')}] "
                    f"{ip_address} {method} {path} "
                    f"-> {status_code}"
                )

                now = time.monotonic()

                if now - last_report >= 30:
                    print(
                        f"Processed {processed} new log entries."
                    )
                    last_report = now

    except PermissionError:
        print("\nPermission denied.")
        print("Run with suitable permission to read the Nginx log.")

    except FileNotFoundError:
        print("\nCould not find the Nginx access log.")
        print("Check LOG_FILE in the configuration.")

    except KeyboardInterrupt:
        print("\n\nBaseline collection stopped.")
        print("Observations saved to:", OUTPUT_FILE)


if __name__ == "__main__":
    main()
