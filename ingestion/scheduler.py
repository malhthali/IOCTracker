import os
import time
import logging
from datetime import datetime, timezone
from dotenv import load_dotenv
from collector import run_collection
from transform import run_transform

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger("threat_scheduler")

MIN_ALLOWED_MINUTES = 15
MAX_ALLOWED_MINUTES = 60


def get_valid_interval_seconds() -> int:
    raw_value = os.getenv("INGEST_INTERVAL_MINUTES", "30").strip()
    try:
        minutes = int(raw_value)
    except ValueError:
        logger.warning("Invalid INGEST_INTERVAL_MINUTES='%s'; falling back to 30 minutes.", raw_value)
        minutes = 30
    if minutes < MIN_ALLOWED_MINUTES:
        logger.warning("Interval %d min is below minimum; adjusting to %d min.", minutes, MIN_ALLOWED_MINUTES)
        minutes = MIN_ALLOWED_MINUTES
    elif minutes > MAX_ALLOWED_MINUTES:
        logger.warning("Interval %d min exceeds maximum; adjusting to %d min.", minutes, MAX_ALLOWED_MINUTES)
        minutes = MAX_ALLOWED_MINUTES
    return minutes * 60


def run_scheduler() -> None:
    interval_seconds = get_valid_interval_seconds()
    interval_minutes = interval_seconds // 60
    logger.info(
        "Scheduler started. Collection will run every %d minute(s) (respecting URLhaus & ThreatFox fair-use limits).",
        interval_minutes,
    )
    while True:
        cycle_start = datetime.now(timezone.utc)
        logger.info("Scheduled run triggered at %s UTC", cycle_start.isoformat())
        try:
            run_collection()
        except Exception as exc:
            logger.exception("Unexpected error during collection: %s", exc)
        try:
            run_transform()
        except Exception as exc:
            logger.exception("Unexpected error during transform: %s", exc)
        logger.info("Sleeping for %d minute(s) until next run...", interval_minutes)
        time.sleep(interval_seconds)


if __name__ == "__main__":
    run_scheduler()