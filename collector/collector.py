#!/usr/bin/env python3
"""
SafeLine WAF - Wazuh SIEM Log Collector

Collects security events from the SafeLine REST API,
normalizes event data, prevents repeated event processing
using SQLite, and writes JSON Lines logs for Wazuh ingestion.

Features:
    - REST API authentication
    - API pagination
    - Persistent event deduplication
    - Attack and action normalization
    - UTC timestamp normalization
    - URL decoding
    - JSON Lines log output
    - Continuous and single-run collection modes
    - Graceful shutdown
"""

import argparse
import json
import logging
import os
import signal
import sqlite3
import time

from datetime import datetime, timezone
from urllib.parse import unquote, urlsplit

import requests
import urllib3


DEFAULT_CONFIG_PATH = "/opt/safeline-collector/config.json"

ATTACK_TYPES = {
    "m_sqli": "SQL Injection",
    "m_xss": "Cross-Site Scripting",
    "m_cmd_injection": "OS Command Injection",
    "m_file_include": "File Inclusion",
}

ACTION_TYPES = {
    0: "allowed",
    1: "blocked",
}

REQUIRED_CONFIG_KEYS = {
    "api_url",
    "api_token",
    "state_db",
    "log_file",
    "page_size",
    "request_timeout",
    "verify_ssl",
    "poll_interval",
}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

logger = logging.getLogger("safeline-collector")


def load_config(config_path: str) -> dict:
    """Load and validate the collector configuration."""

    with open(config_path, "r", encoding="utf-8") as f:
        config = json.load(f)

    if not isinstance(config, dict):
        raise ValueError("Configuration must be a JSON object")

    missing_keys = REQUIRED_CONFIG_KEYS - config.keys()

    if missing_keys:
        raise ValueError(
            "Missing configuration keys: "
            + ", ".join(sorted(missing_keys))
        )

    for key in ("api_url", "api_token", "state_db", "log_file"):
        if not isinstance(config[key], str) or not config[key].strip():
            raise ValueError(f"Invalid configuration value: {key}")

    api_url = urlsplit(config["api_url"])

    if (
        api_url.scheme != "https"
        or not api_url.hostname
        or api_url.username is not None
        or api_url.password is not None
    ):
        raise ValueError(
            "API URL must use HTTPS without embedded credentials"
        )

    if config["api_token"] == "YOUR_SAFELINE_API_TOKEN":
        raise ValueError("Replace the example API token")

    for key in ("page_size", "request_timeout", "poll_interval"):
        if type(config[key]) is not int or config[key] <= 0:
            raise ValueError(
                f"{key} must be a positive integer"
            )

    verify_ssl = config["verify_ssl"]

    if not (
        isinstance(verify_ssl, bool)
        or (
            isinstance(verify_ssl, str)
            and verify_ssl.strip()
        )
    ):
        raise ValueError(
            "verify_ssl must be a boolean or a CA bundle path"
        )

    return config


def initialize_database(config: dict) -> sqlite3.Connection:
    """Initialize the persistent event deduplication database."""

    conn = sqlite3.connect(config["state_db"])

    conn.execute("""
        CREATE TABLE IF NOT EXISTS processed_events (
            event_id TEXT PRIMARY KEY,
            processed_at TEXT NOT NULL
        )
    """)

    conn.commit()

    return conn


def normalize_event(event: dict) -> dict:
    """Normalize SafeLine security events for SIEM ingestion."""

    normalized = dict(event)

    normalized["integration"] = "safeline"
    normalized["product"] = "SafeLine WAF"

    normalized["attack_name"] = ATTACK_TYPES.get(
        event.get("module"),
        "Unknown",
    )

    normalized["action_name"] = ACTION_TYPES.get(
        event.get("action"),
        "unclassified",
    )

    # Decode the URL path for easier security analysis.
    url_path = event.get("url_path")

    normalized["decoded_url_path"] = (
        unquote(url_path)
        if isinstance(url_path, str)
        else ""
    )

    # Convert the source event timestamp to ISO 8601 UTC.
    raw_timestamp = event.get("timestamp")

    if raw_timestamp is None:
        raw_timestamp = event.get("created_at")

    normalized.pop("timestamp", None)

    if raw_timestamp is not None:
        try:
            normalized["timestamp"] = datetime.fromtimestamp(
                float(raw_timestamp),
                tz=timezone.utc,
            ).isoformat()

        except (ValueError, TypeError, OverflowError, OSError):
            logger.warning("Invalid source event timestamp")

    # Record when the collector processed the event.
    normalized["collected_at"] = datetime.now(
        timezone.utc
    ).isoformat()

    return normalized


def process_event(
    event: dict,
    conn: sqlite3.Connection,
    config: dict,
) -> bool:
    """Normalize and store a previously unprocessed event."""

    event_id = event.get("event_id")

    if not isinstance(event_id, str) or not event_id.strip():
        logger.warning("Event without a valid event_id skipped")
        return False

    # Check whether the event has already been processed.
    existing = conn.execute(
        "SELECT 1 FROM processed_events WHERE event_id = ?",
        (event_id,),
    ).fetchone()

    if existing:
        return False

    normalized = normalize_event(event)

    # Append one JSON object per line for Wazuh ingestion.
    with open(
        config["log_file"],
        "a",
        encoding="utf-8",
    ) as f:

        f.write(
            json.dumps(normalized, ensure_ascii=False) + "\n"
        )

        f.flush()
        os.fsync(f.fileno())

    # Record the event only after writing the log successfully.
    conn.execute(
        """
        INSERT INTO processed_events
        (event_id, processed_at)
        VALUES (?, ?)
        """,
        (
            event_id,
            datetime.now(timezone.utc).isoformat(),
        ),
    )

    conn.commit()

    logger.info(
        "New event collected: %r | %s | %s",
        event_id,
        normalized["attack_name"],
        normalized["action_name"],
    )

    return True


def collect_events(
    session: requests.Session,
    conn: sqlite3.Connection,
    config: dict,
) -> None:
    """Retrieve and process paginated SafeLine security events."""

    page = 1
    collected = 0
    received = 0
    seen_pages = set()

    while True:

        response = session.get(
            config["api_url"],
            params={
                "page": page,
                "page_size": config["page_size"],
            },
            timeout=config["request_timeout"],
            verify=config["verify_ssl"],
            allow_redirects=False,
        )

        # Prevent forwarding authentication headers to redirects.
        if 300 <= response.status_code < 400:
            raise ValueError("Unexpected API redirect")

        response.raise_for_status()

        result = response.json()

        if not isinstance(result, dict):
            raise ValueError("Unexpected API response")

        data = result.get("data")

        if not isinstance(data, dict):
            raise ValueError("Unexpected API data structure")

        events = data.get("data")

        if not isinstance(events, list):
            raise ValueError("Invalid event list")

        if not events:
            break

        if not all(isinstance(event, dict) for event in events):
            raise ValueError("Invalid event object")

        # Detect repeated API pages.
        signature = tuple(
            str(event.get("event_id")) for event in events
        )

        if signature in seen_pages:
            raise ValueError("Repeated API page detected")

        seen_pages.add(signature)

        received += len(events)

        for event in events:
            if process_event(event, conn, config):
                collected += 1

        page += 1

    logger.info(
        "Collection completed | Received: %s | New: %s",
        received,
        collected,
    )


def handle_shutdown(signum, frame):
    """Request a graceful shutdown when SIGTERM is received."""

    raise KeyboardInterrupt


def main() -> int:
    """Run the SafeLine security event collector."""

    parser = argparse.ArgumentParser(
        description="SafeLine WAF to Wazuh SIEM Log Collector"
    )

    parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        help="Path to the JSON configuration file",
    )

    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single collection cycle and exit",
    )

    args = parser.parse_args()

    # Restrict permissions for newly created files.
    os.umask(0o027)

    signal.signal(signal.SIGTERM, handle_shutdown)

    try:
        config = load_config(args.config)

    except (OSError, ValueError):
        logger.error(
            "Unable to load or validate the configuration"
        )
        return 1

    if config["verify_ssl"] is False:

        logger.warning(
            "TLS certificate verification is disabled. "
            "Use this setting only in an isolated lab."
        )

        urllib3.disable_warnings(
            urllib3.exceptions.InsecureRequestWarning
        )

    conn = None
    session = None

    try:

        conn = initialize_database(config)

        session = requests.Session()

        session.headers.update({
            "X-SLCE-API-TOKEN": config["api_token"],
            "Accept": "application/json",
        })

        logger.info("SafeLine Log Collector started")

        while True:

            try:
                collect_events(session, conn, config)

            except (requests.RequestException, ValueError) as e:

                # Avoid exposing URLs or sensitive response data.
                logger.error(
                    "Collection failed: %s",
                    type(e).__name__,
                )

                if args.once:
                    return 1

            if args.once:
                break

            time.sleep(config["poll_interval"])

    except (OSError, sqlite3.Error) as e:

        logger.error(
            "Collector storage error: %s",
            type(e).__name__,
        )

        return 1

    except KeyboardInterrupt:

        logger.info("Collector stopped")

    finally:

        if session is not None:
            session.close()

        if conn is not None:
            conn.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())