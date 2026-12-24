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

**Data Flow:**
`domains.txt` ➔ `subfinder` ➔ `httpx (probe + TLS)` ➔ `SQLite (diff engine)` ➔ `Changes Table` & `Telegram Bot API`

### Workflow

1. **Subdomain Enumeration:** `subfinder` fetches passive subdomains for each domain in `domains.txt`.
2. **Active Probing:** `httpx` checks which hosts are live, capturing status codes, titles, and TLS expiry dates.
3. **State Comparison:** Watchtower compares current results against the SQLite database (`subdomains` table).
4. **Alerting:** Detects:
   - `new_subdomain`: Newly discovered host
   - `status_changed`: HTTP status code changed (e.g., `200 -> 403`)
   - `gone`: Host no longer resolves/responds
   - `tls_expiring`: Certificate expires within 14 days (`TLS_WARN_DAYS`)
5. **Notification:** Formats changes and sends them to Telegram in safely chunked messages (< 3900 chars).

---

## 🛠️ Tech Stack

| Category | Tools / Technologies |
| :--- | :--- |
| **Language** | Python 3.12 |
| **Recon Tools** | ProjectDiscovery `subfinder` v2.16.0, `httpx` v1.12.0 |
| **Database** | SQLite3 |
| **Notifications** | Telegram Bot API (via Python stdlib `urllib`) |
| **Containerization** | Docker (Multi-stage build), Docker Compose |
| **CI/CD** | GitHub Actions, GHCR (GitHub Container Registry) |
| **Code Quality & Security** | `ruff`, `pytest`, `Trivy` |

---

## 🚀 Quick Start

### Option 1: Docker Compose (Recommended)

1. **Clone the repository:**
   `git clone https://github.com/moonbull-coder/watchtower.git && cd watchtower`

2. **Create `.env` file:**
   `TELEGRAM_BOT_TOKEN=your_bot_token_here`
   `TELEGRAM_CHAT_ID=your_chat_id_here`
   `INTERVAL_SECONDS=86400`

3. **Add authorized target domains in `domains.txt`:**
   `example.com`

5. **Start the container:**
   `docker compose up -d`

6. **View logs:**
   `docker compose logs -f`

### Option 2: Pull Pre-built Image from GHCR

`docker pull ghcr.io/moonbull-coder/watchtower:latest`

### Option 3: Run Locally (Python Venv)

```bash
python3 -m venv venv
source venv/bin/activate
pip install ruff pytest

# Run tests & lint
ruff check .
pytest -q

# Run single scan
RUN_ONCE=1 python3 watchtower.py
