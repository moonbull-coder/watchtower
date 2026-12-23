import json
import os
import sqlite3
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DB_PATH = os.getenv("DB_PATH", "watchtower.db")
DOMAINS_FILE = os.getenv("DOMAINS_FILE", "domains.txt")
TLS_WARN_DAYS = 14

BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
INTERVAL = int(os.getenv("INTERVAL_SECONDS", "86400"))
RUN_ONCE = os.getenv("RUN_ONCE") == "1"
HEARTBEAT = os.getenv("HEARTBEAT_FILE", "/tmp/heartbeat")


def log(msg):
    print(f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} {msg}", flush=True)


def send_telegram(text):
    if not BOT_TOKEN or not CHAT_ID:
        log("telegram not configured, skipping message")
        return
    # Telegram limit is 4096 chars, so send in chunks of lines
    chunks, cur = [], ""
    for line in text.split("\n"):
        if len(cur) + len(line) + 1 > 3900:
            chunks.append(cur)
            cur = ""
        cur += line + "\n"
    if cur.strip():
        chunks.append(cur)
    for chunk in chunks:
        try:
            data = urllib.parse.urlencode({"chat_id": CHAT_ID, "text": chunk}).encode()
            req = urllib.request.Request(
                f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage", data=data
            )
            urllib.request.urlopen(req, timeout=15).read()
        except Exception as e:
            log(f"telegram send failed: {e}")
        time.sleep(1)


def format_changes(domain, changes):
    lines = [f"[Watchtower] {domain}: {len(changes)} changes"]
    for host, ctype, oldv, newv in changes:
        if ctype == "new_subdomain":
            lines.append(f"NEW {host} (status {newv})")
        elif ctype == "status_changed":
            lines.append(f"STATUS {host}: {oldv} -> {newv}")
        elif ctype == "gone":
            lines.append(f"GONE {host} (was {oldv})")
        elif ctype == "tls_expiring":
            lines.append(f"TLS {host}: {newv}")
    return "\n".join(lines)


def touch_heartbeat():
    try:
        with open(HEARTBEAT, "w") as f:
            f.write(str(time.time()))
    except OSError:
        pass


def init_db(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS subdomains (
            host TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            status_code INTEGER,
            title TEXT,
            tls_expiry TEXT,
            first_seen TEXT,
            last_seen TEXT
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS changes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            time TEXT,
            domain TEXT,
            host TEXT,
            type TEXT,
            old_value TEXT,
            new_value TEXT
        )""")
    conn.commit()


def read_domains():
    if not os.path.exists(DOMAINS_FILE):
        log(f"domains file not found: {DOMAINS_FILE}")
        return []
    with open(DOMAINS_FILE) as f:
        return [
    line.strip().lower()
    for line in f
    if line.strip() and not line.startswith("#")
]

def run_subfinder(domain):
    # returns a set of subdomains, or None if the tool failed
    try:
        p = subprocess.run(
            ["subfinder", "-d", domain, "-silent", "-timeout", "30"],
            capture_output=True, text=True, timeout=900,
        )
    except Exception as e:
        log(f"subfinder error for {domain}: {e}")
        return None
    if p.returncode != 0:
        log(f"subfinder failed for {domain}: {p.stderr.strip()[:200]}")
        return None
    return {line.strip().lower() for line in p.stdout.splitlines() if line.strip()}

def parse_tls_expiry(tls):
    # httpx gives not_after like 2026-03-01T12:00:00Z
    value = (tls or {}).get("not_after")
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).isoformat()
    except ValueError:
        return None


def run_httpx(hosts):
    # returns {host: {status, title, tls_expiry}} for live hosts, or None on failure
    if not hosts:
        return {}

    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("\n".join(hosts))
            path = f.name

        cmd = [
            "httpx", "-l", path, "-json", "-silent",
            "-status-code", "-title", "-tls-grab",
            "-rl", "10", "-t", "10", "-timeout", "10", "-retries", "1",
        ]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
    except Exception as e:
        log(f"httpx error: {e}")
        return None
    finally:
        if path and os.path.exists(path):
            os.remove(path)

    if p.returncode != 0:
        log(f"httpx failed: {p.stderr.strip()[:200]}")
        return None

    live = {}
    for line in p.stdout.splitlines():
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = (d.get("input") or "").lower()
        if not host:
            continue
        live[host] = {
            "status": d.get("status_code"),
            "title": (d.get("title") or "")[:100],
            "tls_expiry": parse_tls_expiry(d.get("tls")),
        }
    return live


def days_left(iso):
    exp = datetime.fromisoformat(iso)
    return (exp - datetime.now(timezone.utc)).days


def scan_domain(conn, domain):
    log(f"scanning {domain}")
    subs = run_subfinder(domain)
    if not subs:
        log(f"no subdomains returned for {domain}, skipping this run")
        return None
    subs.add(domain)

    old = {
        h: s for h, s in conn.execute(
            "SELECT host, status_code FROM subdomains WHERE domain=?", (domain,)
        )
    }
    baseline = len(old) == 0

    # probe new results AND previously known hosts
    live = run_httpx(sorted(subs | set(old)))
    if live is None:
        log(f"httpx failed for {domain}, skipping this run")
        return None

    changes = []
    gone = set()

    for host in sorted(subs):
        if host not in old:
            status = live.get(host, {}).get("status")
            changes.append((host, "new_subdomain", None, str(status)))

    for host, old_status in old.items():
        info = live.get(host)
        new_status = info["status"] if info else None
        if host not in subs and info is None:
            gone.add(host)
            changes.append((host, "gone", str(old_status), None))
        elif new_status != old_status:
            changes.append((host, "status_changed", str(old_status), str(new_status)))

    for host, info in live.items():
        if info["tls_expiry"]:
            d = days_left(info["tls_expiry"])
            if d <= TLS_WARN_DAYS:
                changes.append((host, "tls_expiring", None, f"{d} days left"))

    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    for host in (subs | set(old)) - gone:
        info = live.get(host, {})
        conn.execute(
            """INSERT INTO subdomains
               (host, domain, status_code, title, tls_expiry, first_seen, last_seen)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(host) DO UPDATE SET
                 status_code=excluded.status_code,
                 title=excluded.title,
                 tls_expiry=excluded.tls_expiry,
                 last_seen=excluded.last_seen""",
            (host, domain, info.get("status"), info.get("title"),
             info.get("tls_expiry"), now, now),
        )
    for host in gone:
        conn.execute("DELETE FROM subdomains WHERE host=?", (host,))

    if baseline:
        log(f"{domain}: first run, baseline saved ({len(subs)} subdomains, {len(live)} live)")
        conn.commit()
        return []

    # dedupe tls_expiring: same host + same message already logged?
    filtered_changes = []
    for host, ctype, oldv, newv in changes:
        if ctype == "tls_expiring":
            exists = conn.execute(
                "SELECT 1 FROM changes WHERE host=? AND type=? AND new_value=? LIMIT 1",
                (host, ctype, newv),
            ).fetchone()
            if exists:
                continue
        filtered_changes.append((host, ctype, oldv, newv))

    for host, ctype, oldv, newv in filtered_changes:
        conn.execute(
            "INSERT INTO changes (time, domain, host, type, old_value, new_value) VALUES (?,?,?,?,?,?)",
            (now, domain, host, ctype, oldv, newv),
        )
    conn.commit()
    log(f"{domain}: {len(subs)} subdomains, {len(live)} live, {len(filtered_changes)} changes")
    return filtered_changes


def main():
    conn = sqlite3.connect(DB_PATH)
    init_db(conn)
    send_telegram("[Watchtower] started")
    while True:
        touch_heartbeat()
        for domain in read_domains():
            try:
                changes = scan_domain(conn, domain)
            except Exception as e:
                log(f"scan crashed for {domain}: {e}")
                send_telegram(f"[Watchtower] scan crashed for {domain}: {str(e)[:200]}")
                continue
            if changes is None:
                send_telegram(f"[Watchtower] scan skipped for {domain} (tool failure)")
                continue
            for host, ctype, oldv, newv in changes:
                print(f" CHANGE | {host} | {ctype} | {oldv} -> {newv}")
            if changes:
                send_telegram(format_changes(domain, changes))
        touch_heartbeat()
        if RUN_ONCE:
            break
        log(f"sleeping {INTERVAL} seconds")
        time.sleep(INTERVAL)
    conn.close()


if __name__ == "__main__":
    main()
