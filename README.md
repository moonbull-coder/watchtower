# 🛡️ Watchtower

**Domain & Subdomain Reconnaissance Monitor with Real-Time Telegram Alerts**

Watchtower is an automated security monitoring tool that tracks domains and subdomains, detects new assets, monitors HTTP status changes, tracks TLS certificate expiry, and alerts via Telegram when changes occur.

---

## ✨ Features

- 🔍 **Subdomain Discovery:** Uses `subfinder` to continuously discover subdomains for configured target domains.
- 🌐 **HTTP Probing & Fingerprinting:** Uses `httpx` to capture status codes, page titles, and TLS certificate details.
- 🔔 **Telegram Alerts:** Sends chunked, real-time notifications on new subdomains, status changes, disappeared hosts, and expiring TLS certificates.
- 💾 **SQLite Persistence & Diffing:** Stores baseline state in SQLite and tracks historical changes without duplicate alert spam.
- 🐳 **Multi-Stage Docker Build:** Keeps the final image lightweight (~229 MB) by compiling Go tools in a builder stage and copying only binaries into a Python slim image.
- ⚙️ **CI/CD & Security:** Automated linting (`ruff`), unit testing (`pytest`), multi-arch/container builds to GHCR, and vulnerability scanning with `Trivy`.
- ❤️ **Healthcheck & Auto-Restart:** Heartbeat file integration for Docker healthchecks and `restart: unless-stopped` support.

---

## 🏗️ Architecture

```text
domains.txt ──▶ subfinder ──▶ httpx (probe + TLS) ──▶ SQLite (diff engine)
                                                          │
                                                          ├──▶ Changes table
                                                          └──▶ Telegram Bot API


Workflow

    Subdomain Enumeration: subfinder fetches passive subdomains for each domain in domains.txt.

    Active Probing: httpx checks which hosts are live, capturing status codes, titles, and TLS expiry dates.

    State Comparison: Watchtower compares current results against the SQLite database (subdomains table).

    Alerting: Detects:

        new_subdomain: Newly discovered host

        status_changed: HTTP status code changed (e.g., 200 -> 403)

        gone: Host no longer resolves/responds

        tls_expiring: Certificate expires within 14 days (TLS_WARN_DAYS)

    Notification: Formats changes and sends them to Telegram in safely chunked messages (< 3900 chars).

🛠️ Tech Stack
Category	Tools / Technologies
Language	Python 3.12
Recon Tools	ProjectDiscovery subfinder v2.16.0, httpx v1.12.0
Database	SQLite3
Notifications	Telegram Bot API (via Python stdlib urllib)
Containerization	Docker (Multi-stage build), Docker Compose
CI/CD	GitHub Actions, GHCR (GitHub Container Registry)
Code Quality & Security	ruff, pytest, Trivy

🚀 Quick Start (Local / Docker)
Option 1: Docker Compose (Recommended)

    Clone the repository:
    bash

    git clone https://github.com/moonbull-coder/watchtower.git
    cd watchtower

    Create .env file:
    env

    TELEGRAM_BOT_TOKEN=your_bot_token_here
    TELEGRAM_CHAT_ID=your_chat_id_here
    INTERVAL_SECONDS=86400

    Add target domains in domains.txt:
    text

    example.com
    chatgpt.com

    Start the container:
    bash

    docker compose up -d

    View logs:
    bash

    docker compose logs -f

Option 2: Pull Pre-built Image from GHCR
bash

docker pull ghcr.io/moonbull-coder/watchtower:latest

Option 3: Run Locally (Python Venv)
bash

python3 -m venv venv
source venv/bin/activate
pip install ruff pytest

# Run tests & lint
ruff check .
pytest -q

# Run single scan
RUN_ONCE=1 python3 watchtower.py

⚙️ Configuration (Environment Variables)
Variable	Default	Description
DB_PATH	watchtower.db	Path to SQLite database (/data/watchtower.db in Docker)
DOMAINS_FILE	domains.txt	Path to domains list file
TELEGRAM_BOT_TOKEN	(none)	Telegram bot token from @BotFather
TELEGRAM_CHAT_ID	(none)	Target Telegram chat/user ID
INTERVAL_SECONDS	86400	Loop sleep interval (24 hours by default)
RUN_ONCE	0	Set to 1 to run one scan and exit
HEARTBEAT_FILE	/tmp/heartbeat	File updated each loop for Docker healthcheck
🗄️ Database Schema
subdomains table

    host (PK), domain, status_code, title, tls_expiry, first_seen, last_seen

changes table

    id, time, domain, host, type, old_value, new_value

🔄 CI/CD Pipeline

Every push to main triggers GitHub Actions (.github/workflows/ci.yml):

    test job:

        Sets up Python 3.12

        Installs ruff and pytest

        Runs ruff check .

        Runs pytest -q

    image job (runs only if test passes):

        Builds Docker image with Buildx + GHA layer cache

        Pushes to GHCR (latest and commit SHA tags)

        Runs Trivy vulnerability scan (HIGH,CRITICAL)

🧪 Testing & Linting
bash

ruff check .
pytest -q

📝 Notes & Design Decisions

    No Third-Party Python Dependencies: Telegram API calls, HTTP chunking, and JSON parsing all use Python's standard library.

    Baseline Protection: First run for any domain saves a baseline without firing a flood of "new" alerts.

    TLS Deduplication: Prevents logging duplicate tls_expiring alerts for the exact same message.

    Graceful Failure: If subfinder or httpx fails transiently, the domain scan is skipped cleanly and reported via Telegram.

👤 Author

Tej Singh (@moonbull-coder)
