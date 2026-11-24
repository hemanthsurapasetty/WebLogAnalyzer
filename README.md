# WebLogAnalyzer

An enterprise-grade, local-first Nginx security log monitoring and AI investigation platform. WebLogAnalyzer combines deterministic Python threat detection, high-throughput log ingestion into PostgreSQL, and conversational security investigation powered by **LangGraph** and **Groq (`openai/gpt-oss-120b`)**.

---

## Architecture Overview

```text
Nginx Access Log (/var/log/nginx/access.log) ──┐
Nginx Error Log  (/var/log/nginx/error.log)  ──┤
                                               ▼
                                   [Log Collector]
                      (Transactional byte-offset & inode tracking,
                       safe rotation, partial line buffering)
                                               │
                                               ▼
                                   [Separate Parsers]
                      (Access: Combined format IPv4/IPv6 / Error: standard)
                                               │
                                               ▼
                                      [PostgreSQL DB]
                      (access_logs, error_logs, collector_state)
                                               │
                                               ▼
                              [Python Security Detection Engine]
                      (5 Deterministic rules: 404 scans, path probes,
                       HTTP floods, 5xx faults, SQLi patterns)
                                               │
                                               ▼
                                      [Security Alerts]
                              (Stored in `security_alerts` table)
                                               │
                                               ▼
                           [AI Security Chatbot (LangGraph)]
                      (Bounded query tools, dynamic sliding-window
                       memory compaction, continuous multi-turn CLI)
```

---

## Key Features

1. **Deterministic Python Threat Detection**:
   - **Repeated 404 Enumeration**: Detects client IPs generating > 20 HTTP 404 responses in 5 minutes (directory busting).
   - **Sensitive Path Probing**: Flags targeted reconnaissance against `/.env`, `/.git`, `/wp-config.php`, `/wp-admin`, `/phpmyadmin`, `/etc/passwd`, and backup/archive files.
   - **High Request Rate (HTTP Flood)**: Detects IPs issuing > 100 requests in 60 seconds.
   - **Repeated Server-Side Errors**: Alerts on > 10 HTTP 5xx responses in 5 minutes, classified objectively as potential upstream instability or vulnerability triggering without jumping to unevidenced compromise conclusions.
   - **SQL Injection Probing**: Identifies suspicious SQL syntax probe patterns as low-confidence indicators.
   - **Deduplication & Cooldown**: Automatically coalesces recurring events for the same IP within a 10-minute cooldown window.

2. **Zero-Data-Loss Transactional Log Collection**:
   - Ingests both `/var/log/nginx/access.log` and `/var/log/nginx/error.log` concurrently.
   - Tracks unique file identity `dev:<device>_ino:<inode>` to reliably detect log rotation and file truncation.
   - Inserts batches of parsed records and advances collector checkpoints within the same atomic database transaction.

3. **AI-Assisted Investigation Agent**:
   - Preserves Groq `openai/gpt-oss-120b` and LangGraph stateful execution.
   - Strictly evidence-grounded: Tools return bounded database rows (max 50) and aggregated IP dossiers.
   - Token-managed memory: Automatically condenses chat history when approaching context limits.
   - Continuous multi-turn interaction loop supporting configurable session IDs.

---

## Prerequisites

- **Python 3.10+** (tested on Python 3.12)
- **PostgreSQL 14+**
- **Groq API Key** (for conversational AI assistant)
- **Nginx Web Server** (local or remote mounted logs)

---

## Setup & Installation

### 1. Clone & Set Up Virtual Environment

```bash
cd WebLogAnalyzer
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure PostgreSQL Database

Log into PostgreSQL and create a database and dedicated user:

```sql
CREATE DATABASE webloganalyzer;
CREATE USER weblog_user WITH ENCRYPTED PASSWORD 'secure_password';
GRANT ALL PRIVILEGES ON DATABASE webloganalyzer TO weblog_user;
```

Run schema initialization:

```bash
psql -U weblog_user -d webloganalyzer -f db/schema.sql
```

### 3. Configure Environment Variables

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Edit `.env` with your credentials:

```env
GROQ_API_KEY=gsk_your_groq_api_key_here
DATABASE_URL=postgresql://weblog_user:secure_password@localhost:5432/webloganalyzer
NGINX_ACCESS_LOG=/var/log/nginx/access.log
NGINX_ERROR_LOG=/var/log/nginx/error.log
COLLECTION_INTERVAL=5.0
```

> **Log File Permissions**: Ensure the user running the collector has read permissions to the Nginx log directory and files (e.g., add user to the `adm` group: `sudo usermod -aG adm $USER`). Do not run the entire project as root.

---

## Running the Components

### 1. Start Log Ingestion Pipeline

To start continuously tailing Nginx access and error logs:

```bash
python3 log_pipeline/run_pipeline.py
```

### 2. Run the Security Detection Engine

Run detection engine scans (either as a background service or manually):

```bash
python3 -c "
import asyncio
from db.connection import get_pool
from detection.detection_engine import DetectionEngine

async def run():
    pool = await get_pool()
    engine = DetectionEngine(pool)
    results = await engine.run_all_rules()
    print('Detection results:', results)

asyncio.run(run())
"
```

### 3. Launch the AI Security Investigation Chatbot

Start an interactive investigation session:

```bash
python3 llm_part/chatbot.py
```

To resume an existing investigation session, pass the session ID:

```bash
python3 llm_part/chatbot.py session_incident_42
```

---

## Example Investigation Session

```text
======================================================================
WebLogAnalyzer AI Security Assistant
Session ID: session_9a41b2c3
Type your questions below. Enter 'exit', 'quit', or 'q' to end session.
======================================================================

You: Show me the active security alerts.

AI: Active Security Alerts (2):
[AlertID: ALERT-20261124-b1c2d3 | Rule: SENSITIVE_PATH_PROBE | IP: 192.168.1.105 | Severity: HIGH (Conf: high) | Events: 6 | Seen: 14:10:02 to 14:10:45 | Target: /.env, /wp-admin, /wp-config.php]
[AlertID: ALERT-20261124-e4f5a6 | Rule: REPEATED_404_ENUMERATION | IP: 192.168.1.105 | Severity: MEDIUM (Conf: high) | Events: 34 | Seen: 14:09:50 to 14:11:10 | Target: /admin, /config, /backup.sql]

You: Investigate IP 192.168.1.105 and pull concrete evidence for the sensitive path alert.

AI: === Security Investigation Dossier for IP: 192.168.1.105 ===
Total Access Requests: 48
Client Errors (4xx): 42 | Server Errors (5xx): 0
First Seen: 2026-11-24 14:09:50+0000 | Last Seen: 2026-11-24 14:11:15+0000

Top Targeted Endpoints:
  - /.env: 3 requests
  - /wp-admin: 2 requests
  - /wp-config.php: 1 request
  - /admin: 15 requests
  - /backup.sql: 8 requests

Concrete Log Evidence for ALERT-20261124-b1c2d3:
  - [Log #1201] 2026-11-24 14:10:02 -> GET /.env (Status: 404)
  - [Log #1204] 2026-11-24 14:10:15 -> GET /wp-admin (Status: 404)
  - [Log #1209] 2026-11-24 14:10:45 -> GET /wp-config.php (Status: 404)

Assessment:
Client IP 192.168.1.105 conducted an automated reconnaissance scan targeting web application configurations. Because all requests returned HTTP 404, there is no evidence of successful compromise or data leakage.

You: exit

Session terminated.
```

---

## Running Unit Tests

The test suite covers log parsers (IPv4, IPv6, missing/quoted fields, malformed lines), log collector transactional state & rotation handling, detection engine thresholds, and bounded LangGraph tool outputs using fixtures and mocks:

```bash
pytest
```

Expected output:
```text
tests/test_collector.py ...                                              [ 16%]
tests/test_detection.py .....                                            [ 44%]
tests/test_parsers.py .......                                            [ 83%]
tests/test_tools.py ...                                                  [100%]

============================== 18 passed in 0.62s ==============================
```

---

## Project Structure

```text
WebLogAnalyzer/
├── db/
│   ├── __init__.py
│   ├── connection.py               # asyncpg connection pool & schema migration
│   └── schema.sql                  # PostgreSQL DDL (access, error, collector, alerts)
├── log_pipeline/
│   ├── __init__.py
│   ├── access_parser.py            # Nginx combined log format parser
│   ├── error_parser.py             # Nginx error log format parser
│   ├── log_collector.py            # Rotation-aware file tailer & transactional checkpointing
│   └── run_pipeline.py             # Standalone runner for continuous collection
├── detection/
│   ├── __init__.py
│   └── detection_engine.py         # Deterministic rule engine (404, probes, flood, 5xx, SQLi)
├── llm_part/
│   ├── __init__.py
│   ├── PROMPTS.py                  # Preserved & enriched analyst system prompts
│   ├── tools_for_model.py          # PostgreSQL LangChain retrieval tools
│   ├── analysis_file.py            # LangGraph structured analysis workflow
│   ├── chatbot.py                  # Continuous multi-turn AI investigation assistant
│   └── checkpoints.db              # SQLite LangGraph conversational session storage
├── tests/
│   ├── test_collector.py           # Collector rotation and partial line tests
│   ├── test_detection.py           # Detection threshold and deduplication tests
│   ├── test_parsers.py             # Access and error log format parsing tests
│   └── test_tools.py               # Bounded LangChain tool output tests
├── pytest.ini                      # Pytest configuration
├── requirements.txt                # Pinned dependencies
├── .env.example                    # Environment variable template
└── README.md                       # Documentation
```
