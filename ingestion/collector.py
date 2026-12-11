import os
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path
import requests
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("threat_collector")

RAW_DATA_DIR = Path(os.getenv("RAW_DATA_DIR", "/app/data/raw"))
THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/"
AUTH_KEY = (
    os.getenv("ABUSECH_AUTH_KEY", "").strip()
    or os.getenv("THREATFOX_AUTH_KEY", "").strip()
)

# URLhaus feeds (Project Idea #10): country, ASN and TLD feeds.
# Each feed has a fixed URL that returns CSV. Fair use: no more than every 10 minutes.
# File names follow urlhaus_<type>_<value>_csv so transform.py knows each row's source.
URLHAUS_FEEDS = {
    "urlhaus_country_SA_csv": "https://urlhaus.abuse.ch/feeds/country/SA/",
    "urlhaus_country_AE_csv": "https://urlhaus.abuse.ch/feeds/country/AE/",
    "urlhaus_country_RU_csv": "https://urlhaus.abuse.ch/feeds/country/RU/",
    "urlhaus_country_EG_csv": "https://urlhaus.abuse.ch/feeds/country/EG/",
    "urlhaus_country_KW_csv": "https://urlhaus.abuse.ch/feeds/country/KW/",
    "urlhaus_asn_12389_csv": "https://urlhaus.abuse.ch/feeds/asn/12389/",
    "urlhaus_tld_sa_csv": "https://urlhaus.abuse.ch/feeds/tld/sa/",
}

# URLhaus database dump of recent URLs (past 30 days). Regenerated every 5 minutes;
# fair use: no more than every 5 minutes. Needs the Auth-Key inside the URL.
URLHAUS_DUMP_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"


def safe(text) -> str:
    """Hide the Auth-Key if it appears in a log message (for example inside a URL)."""
    text = str(text)
    return text.replace(AUTH_KEY, "***") if AUTH_KEY else text


def ensure_dirs() -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    run_dir = RAW_DATA_DIR / timestamp
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def download(name: str, url: str, run_dir: Path) -> None:
    try:
        logger.info("Fetching URLhaus source: %s", name)
        response = requests.get(url, timeout=120)
        response.raise_for_status()
        out_file = run_dir / f"{name}.csv"
        out_file.write_bytes(response.content)
        logger.info("Saved %s (%d bytes)", out_file.name, len(response.content))
    except requests.RequestException as exc:
        logger.error("Failed to fetch URLhaus source %s: %s", name, safe(exc))


def fetch_urlhaus_sources(run_dir: Path) -> None:
    for name, url in URLHAUS_FEEDS.items():
        download(name, url, run_dir)
        time.sleep(1)  # fair use: pause 1 second between requests

    if AUTH_KEY and not AUTH_KEY.startswith("ضع_"):
        download("urlhaus_dump_recent_csv", URLHAUS_DUMP_URL.format(key=AUTH_KEY), run_dir)
        time.sleep(1)  # pause before the ThreatFox request
    else:
        logger.warning("Auth-Key is not set; skipping URLhaus database dump.")


def fetch_threatfox_iocs(run_dir: Path, days: int = 7) -> None:
    if not AUTH_KEY or AUTH_KEY.startswith("ضع_"):
        logger.warning("Auth-Key is not set; skipping ThreatFox API call.")
        return

    headers = {
        "Auth-Key": AUTH_KEY,
        "Content-Type": "application/json",
    }
    payload = {
        "query": "get_iocs",
        "days": days,
    }

    try:
        logger.info("Fetching ThreatFox IOCs for the last %d days...", days)
        response = requests.post(
            THREATFOX_API_URL,
            headers=headers,
            json=payload,
            timeout=60,
        )
        response.raise_for_status()
        data = response.json()

        out_file = run_dir / "threatfox_iocs.json"
        out_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        count = len(data.get("data", [])) if isinstance(data, dict) else 0
        logger.info("Saved %s (%d IOC records)", out_file.name, count)
    except requests.RequestException as exc:
        logger.error("Failed to fetch ThreatFox IOCs: %s", safe(exc))
    except ValueError as exc:
        logger.error("Failed to parse ThreatFox JSON response: %s", safe(exc))


def run_collection() -> None:
    logger.info("Starting ingestion collection cycle...")
    run_dir = ensure_dirs()
    fetch_urlhaus_sources(run_dir)
    fetch_threatfox_iocs(run_dir, days=7)
    logger.info("Ingestion collection cycle finished.")


if __name__ == "__main__":
    run_collection()