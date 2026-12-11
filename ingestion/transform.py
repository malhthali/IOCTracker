import ipaddress
import os
import csv
import json
import logging
import re
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import requests
import psycopg2
from psycopg2.extras import execute_values

logger = logging.getLogger("threat_transform")

RAW_DATA_DIR = Path(os.getenv("RAW_DATA_DIR", "/app/data/raw"))
FP_API_URL = "https://hunting-api.abuse.ch/api/v1/"

# ---------------------------------------------------------------------------
# Validation schema: the rules every incoming row must pass before loading.
# A row that breaks a rule is rejected (or the bad value is cleared) and the
# reason is counted in the log.
# ---------------------------------------------------------------------------
VALIDATION_SCHEMA = {
    "urlhaus_urls": {
        # Required in every URLhaus source
        "required_not_empty": ["url", "date_added", "url_status"],
        # Extra required columns per source. Country is required only in country feeds:
        # ASN/TLD feeds leave it empty for some CDN-hosted URLs, and the database dump
        # has no host, IP, ASN or country columns at all.
        "required_by_source": {
            "country": ["host", "country"],
            "asn": ["host"],
            "tld": ["host"],
            "dump": [],
        },
        "url_prefix": ("http://", "https://"),
        "date_format": "%Y-%m-%d %H:%M:%S",
        "allowed_url_status": {"online", "offline"},
        "sources": ["country", "asn", "tld", "dump"],
    },
    "threatfox_iocs": {
        "required_not_empty": ["id", "ioc", "ioc_type", "first_seen"],
        "date_format": "%Y-%m-%d %H:%M:%S",
        "confidence_range": (0, 100),  # out of range -> value cleared (NULL)
        "max_age_days": 180,           # Abuse.ch 6-month IOC expiration
    },
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS urlhaus_urls (
    url TEXT PRIMARY KEY,
    date_added TIMESTAMP,
    url_status TEXT,
    threat TEXT,
    host TEXT,
    tld TEXT,
    ip_address TEXT,
    asn TEXT,
    country TEXT
);
ALTER TABLE urlhaus_urls ADD COLUMN IF NOT EXISTS tld TEXT;
ALTER TABLE urlhaus_urls ADD COLUMN IF NOT EXISTS tags TEXT;
ALTER TABLE urlhaus_urls ADD COLUMN IF NOT EXISTS source TEXT;

CREATE TABLE IF NOT EXISTS malware_families (
    id SERIAL PRIMARY KEY,
    name TEXT UNIQUE NOT NULL
);

CREATE TABLE IF NOT EXISTS threatfox_iocs (
    id BIGINT PRIMARY KEY,
    ioc_value TEXT,
    ioc_type TEXT,
    threat_type TEXT,
    confidence_level INTEGER,
    first_seen TIMESTAMP,
    last_seen TIMESTAMP,
    tags TEXT,
    reporter TEXT,
    family_id INTEGER REFERENCES malware_families(id),
    url TEXT REFERENCES urlhaus_urls(url)
);
ALTER TABLE threatfox_iocs ADD COLUMN IF NOT EXISTS last_seen TIMESTAMP;
ALTER TABLE threatfox_iocs ADD COLUMN IF NOT EXISTS tags TEXT;
ALTER TABLE threatfox_iocs ADD COLUMN IF NOT EXISTS reporter TEXT;

CREATE TABLE IF NOT EXISTS ioc_url_links (
    ioc_id BIGINT REFERENCES threatfox_iocs(id),
    url TEXT REFERENCES urlhaus_urls(url),
    match_type TEXT,
    PRIMARY KEY (ioc_id, url)
);

CREATE TABLE IF NOT EXISTS false_positives (
    id INTEGER PRIMARY KEY,
    platform TEXT,
    entry_type TEXT,
    entry_value TEXT,
    removed_at TIMESTAMP,
    removed_by TEXT,
    removal_notes TEXT
);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_url_status') THEN
        ALTER TABLE urlhaus_urls ADD CONSTRAINT chk_url_status
            CHECK (url_status IN ('online', 'offline')) NOT VALID;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'chk_confidence') THEN
        ALTER TABLE threatfox_iocs ADD CONSTRAINT chk_confidence
            CHECK (confidence_level BETWEEN 0 AND 100) NOT VALID;
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_urlhaus_host ON urlhaus_urls (lower(host));
CREATE INDEX IF NOT EXISTS idx_urlhaus_tld ON urlhaus_urls (tld);
CREATE INDEX IF NOT EXISTS idx_urlhaus_source ON urlhaus_urls (source);
CREATE INDEX IF NOT EXISTS idx_urlhaus_ip ON urlhaus_urls (ip_address);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON threatfox_iocs (lower(ioc_value));
CREATE INDEX IF NOT EXISTS idx_fp_value ON false_positives (lower(entry_value));
CREATE INDEX IF NOT EXISTS idx_iocs_url ON threatfox_iocs (url);
CREATE INDEX IF NOT EXISTS idx_links_url ON ioc_url_links (url);
"""


def get_conn():
    return psycopg2.connect(
        host=os.getenv("POSTGRES_HOST", "db"),
        port=5432,
        dbname=os.getenv("POSTGRES_DB"),
        user=os.getenv("POSTGRES_USER"),
        password=os.getenv("POSTGRES_PASSWORD"),
    )


def parse_ts(value):
    value = (value or "").replace(" UTC", "").strip()
    if not value or value == "None":
        return None
    try:
        return datetime.strptime(value, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def extract_tld(host):
    if not host:
        return None
    clean_host = host.strip().lower().split(":")[0]
    try:
        ipaddress.ip_address(clean_host)
        return None
    except ValueError:
        pass
    parts = clean_host.rsplit(".", 1)
    return f".{parts[1]}" if len(parts) == 2 and parts[1].isalpha() else None


def normalize_asn(asn_value):
    if not asn_value:
        return None
    val = str(asn_value).strip().upper()
    if not val or val in ("NONE", "NULL", "N/A"):
        return None
    return val if val.startswith("AS") else f"AS{val}"


def flatten_tags(tags_value):
    if not tags_value:
        return ""
    if isinstance(tags_value, list):
        return ",".join(sorted({str(t).strip() for t in tags_value if str(t).strip()}))
    return str(tags_value).strip()


def split_tags(value):
    """URLhaus tags come as 'elf|Mirai' (feeds) or 'elf,Mirai' (dump) -> 'Mirai,elf'."""
    parts = {p.strip() for p in re.split(r"[|,]", value or "")
             if p.strip() and p.strip().lower() not in ("none", "null")}
    return ",".join(sorted(parts)) or None


# URLhaus header names -> our column names
URLHAUS_COLUMNS = {
    "dateadded": "date_added", "url": "url", "url_status": "url_status",
    "threat": "threat", "tags": "tags", "host": "host",
    "ipaddress": "ip_address", "asnumber": "asn", "country": "country",
}
# Used only if a file has no header line: country feeds have 8 columns, ASN/TLD feeds 9
DEFAULT_HEADERS = {
    8: ["dateadded", "url", "url_status", "threat", "host", "ipaddress", "asnumber", "country"],
    9: ["dateadded", "url", "url_status", "threat", "tags", "host", "ipaddress", "asnumber", "country"],
}


def read_urlhaus_file(path):
    """Read a URLhaus CSV (feed or dump) using its own header line. Yields a dict per row,
    or None for a row whose column count does not match the header."""
    header = None
    data_lines = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if line.startswith("#"):
                text = line.lstrip("#").strip()
                if "dateadded" in text.lower() and "url" in text.lower():
                    names = next(csv.reader([text]))
                    header = [n.strip().lower().replace("(utc)", "").replace(" ", "") for n in names]
                continue
            if line.strip():
                data_lines.append(line)
    for r in csv.reader(data_lines):
        if not r:
            continue
        names = header or DEFAULT_HEADERS.get(len(r))
        if not names or len(r) != len(names):
            yield None
            continue
        yield {URLHAUS_COLUMNS[n]: v.strip() for n, v in zip(names, r) if n in URLHAUS_COLUMNS}


def validate_urlhaus_row(rec, source):
    """Return the reason a URLhaus row fails the schema, or None if it passes."""
    rules = VALIDATION_SCHEMA["urlhaus_urls"]
    if rec is None:
        return "missing_columns"
    if not rec.get("url"):
        return "empty_url"
    if not rec["url"].startswith(rules["url_prefix"]):
        return "invalid_url"
    if parse_ts(rec.get("date_added")) is None:
        return "invalid_date"
    if rec.get("url_status") not in rules["allowed_url_status"]:
        return "invalid_status"
    for col in rules["required_by_source"].get(source, []):
        if not rec.get(col):
            return f"empty_{col}"
    return None


def load_urlhaus(cur, run_dir):
    rows = {}
    reasons = Counter()
    per_source = Counter()
    expired = 0
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=180)
    for path in sorted(run_dir.glob("urlhaus_*_csv.csv")):
        source = path.name.split("_")[1]          # country / asn / tld / dump
        if source not in VALIDATION_SCHEMA["urlhaus_urls"]["sources"]:
            continue
        for rec in read_urlhaus_file(path):
            reason = validate_urlhaus_row(rec, source)
            if reason:
                reasons[f"{source}:{reason}"] += 1
                continue
            # 6-month window: an offline URL older than 180 days is skipped, not loaded
            if rec["url_status"] == "offline" and parse_ts(rec["date_added"]) < cutoff:
                expired += 1
                continue
            per_source[source] += 1
            url = rec["url"]
            host = rec.get("host") or urlparse(url).hostname or None
            new = {
                "date_added": parse_ts(rec["date_added"]),
                "url_status": rec["url_status"],
                "threat": rec.get("threat") or None,
                "host": host,
                "tld": extract_tld(host),
                "ip_address": rec.get("ip_address") or None,
                "asn": normalize_asn(rec.get("asn")),
                "country": rec.get("country") or None,
                "tags": split_tags(rec.get("tags")),
            }
            old = rows.get(url)
            if old is None:
                new["sources"] = {source}
                rows[url] = new
            else:
                # The same URL in several sources: keep known values, fill the gaps, merge tags
                for k, v in new.items():
                    if k == "tags":
                        old["tags"] = split_tags(",".join(t for t in (old["tags"], v) if t))
                    elif old.get(k) is None and v is not None:
                        old[k] = v
                old["sources"].add(source)

    if rows:
        execute_values(
            cur,
            """
            INSERT INTO urlhaus_urls (url, date_added, url_status, threat, host, tld, ip_address, asn, country, tags, source)
            VALUES %s
            ON CONFLICT (url) DO UPDATE SET
                url_status = EXCLUDED.url_status,
                threat = COALESCE(EXCLUDED.threat, urlhaus_urls.threat),
                host = COALESCE(EXCLUDED.host, urlhaus_urls.host),
                tld = COALESCE(EXCLUDED.tld, urlhaus_urls.tld),
                ip_address = COALESCE(EXCLUDED.ip_address, urlhaus_urls.ip_address),
                asn = COALESCE(EXCLUDED.asn, urlhaus_urls.asn),
                country = COALESCE(EXCLUDED.country, urlhaus_urls.country),
                tags = COALESCE(EXCLUDED.tags, urlhaus_urls.tags),
                source = EXCLUDED.source
            """,
            [
                (url, r["date_added"], r["url_status"], r["threat"], r["host"], r["tld"],
                 r["ip_address"], r["asn"], r["country"], r["tags"], ",".join(sorted(r["sources"])))
                for url, r in rows.items()
            ],
            page_size=5000,
        )

    # Rows already in the table that have aged out since an earlier run
    cur.execute(
        "DELETE FROM ioc_url_links WHERE url IN (SELECT url FROM urlhaus_urls WHERE date_added < %s AND url_status = 'offline')",
        (cutoff,),
    )
    cur.execute(
        "UPDATE threatfox_iocs SET url = NULL WHERE url IN (SELECT url FROM urlhaus_urls WHERE date_added < %s AND url_status = 'offline')",
        (cutoff,),
    )
    cur.execute(
        "DELETE FROM urlhaus_urls WHERE date_added < %s AND url_status = 'offline'",
        (cutoff,),
    )
    removed_old = cur.rowcount
    logger.info("URLhaus: %d unique URLs upserted (rows by source: %s), %d skipped (offline, older than 6 months), "
                "%d expired rows removed, %d rejected by quality checks %s",
                len(rows), dict(per_source), expired, removed_old,
                sum(reasons.values()), dict(reasons) if reasons else "")


def load_threatfox(cur, run_dir):
    path = run_dir / "threatfox_iocs.json"
    if not path.exists():
        logger.warning("No ThreatFox file in %s; skipping.", run_dir.name)
        return

    data = json.loads(path.read_text(encoding="utf-8")).get("data") or []
    cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=180)

    families = {(i.get("malware_printable") or "Unknown") for i in data}
    if families:
        execute_values(
            cur,
            "INSERT INTO malware_families (name) VALUES %s ON CONFLICT (name) DO NOTHING",
            [(f,) for f in families],
        )
    cur.execute("SELECT name, id FROM malware_families")
    family_ids = dict(cur.fetchall())

    cur.execute("SELECT url FROM urlhaus_urls")
    known_urls = {row[0] for row in cur.fetchall()}

    rules = VALIDATION_SCHEMA["threatfox_iocs"]
    low, high = rules["confidence_range"]
    rows = {}
    expired = 0
    reasons = Counter()
    for i in data:
        if not str(i.get("id") or "").strip():
            reasons["empty_id"] += 1
            continue
        if not str(i.get("ioc") or "").strip():
            reasons["empty_ioc"] += 1
            continue
        if not str(i.get("ioc_type") or "").strip():
            reasons["empty_ioc_type"] += 1
            continue
        first_seen = parse_ts(i.get("first_seen"))
        if first_seen is None:
            reasons["invalid_first_seen"] += 1
            continue
        if first_seen < cutoff:
            expired += 1
            continue
        confidence = i.get("confidence_level")
        try:
            confidence = int(confidence) if confidence is not None else None
        except (TypeError, ValueError):
            confidence = None
        if confidence is not None and not (low <= confidence <= high):
            reasons["confidence_out_of_range_cleared"] += 1
            confidence = None
        family = i.get("malware_printable") or "Unknown"
        link = i["ioc"] if i.get("ioc_type") == "url" and i["ioc"] in known_urls else None
        rows[int(i["id"])] = (
            int(i["id"]),
            i["ioc"],
            i.get("ioc_type"),
            i.get("threat_type"),
            confidence,
            first_seen,
            parse_ts(i.get("last_seen")),
            flatten_tags(i.get("tags")),
            i.get("reporter"),
            family_ids[family],
            link,
        )

    if rows:
        execute_values(
            cur,
            """
            INSERT INTO threatfox_iocs (
                id, ioc_value, ioc_type, threat_type,
                confidence_level, first_seen, last_seen, tags, reporter, family_id, url
            )
            VALUES %s
            ON CONFLICT (id) DO UPDATE SET
                confidence_level = EXCLUDED.confidence_level,
                last_seen = COALESCE(EXCLUDED.last_seen, threatfox_iocs.last_seen),
                tags = CASE WHEN EXCLUDED.tags <> '' THEN EXCLUDED.tags ELSE threatfox_iocs.tags END,
                url = COALESCE(EXCLUDED.url, threatfox_iocs.url)
            """,
            list(rows.values()),
            page_size=5000,
        )

    cur.execute(
        "DELETE FROM ioc_url_links WHERE ioc_id IN (SELECT id FROM threatfox_iocs WHERE first_seen < %s)",
        (cutoff,),
    )
    cur.execute("DELETE FROM threatfox_iocs WHERE first_seen < %s", (cutoff,))
    removed_old = cur.rowcount

    rejected = sum(n for k, n in reasons.items() if not k.endswith("_cleared"))
    logger.info(
        "ThreatFox: %d rows upserted, %d skipped (older than 6 months), %d rejected, %d expired rows removed %s",
        len(rows),
        expired,
        rejected,
        removed_old,
        dict(reasons) if reasons else "",
    )


def link_sources(cur):
    cur.execute(
        """
        INSERT INTO ioc_url_links (ioc_id, url, match_type)
        SELECT t.id, u.url, 'url'
        FROM threatfox_iocs t JOIN urlhaus_urls u ON t.ioc_value = u.url
        WHERE t.ioc_type = 'url'
        ON CONFLICT DO NOTHING
        """
    )
    cur.execute(
        """
        INSERT INTO ioc_url_links (ioc_id, url, match_type)
        SELECT t.id, u.url, 'domain'
        FROM threatfox_iocs t JOIN urlhaus_urls u ON lower(t.ioc_value) = lower(u.host)
        WHERE t.ioc_type = 'domain'
        ON CONFLICT DO NOTHING
        """
    )
    cur.execute(
        """
        INSERT INTO ioc_url_links (ioc_id, url, match_type)
        SELECT t.id, u.url, 'ip'
        FROM threatfox_iocs t JOIN urlhaus_urls u ON split_part(t.ioc_value, ':', 1) = u.ip_address
        WHERE t.ioc_type = 'ip:port'
        ON CONFLICT DO NOTHING
        """
    )
    cur.execute("SELECT COUNT(DISTINCT ioc_id) FROM ioc_url_links")
    logger.info("Linking: %d ThreatFox IOCs linked to URLhaus", cur.fetchone()[0])


def refresh_false_positives(cur):
    key = (
        os.getenv("ABUSECH_AUTH_KEY", "").strip()
        or os.getenv("THREATFOX_AUTH_KEY", "").strip()
    )
    try:
        r = requests.post(
            FP_API_URL,
            headers={"Auth-Key": key},
            json={"query": "get_fplist", "format": "json"},
            timeout=60,
        )
        r.raise_for_status()
        fp = r.json()
        if isinstance(fp, dict) and "query_status" not in fp:
            rows = [
                (
                    int(fid),
                    e.get("platform"),
                    e.get("entry_type"),
                    e.get("entry_value"),
                    parse_ts(e.get("time_stamp")),
                    e.get("removed_by"),
                    e.get("removal_notes"),
                )
                for fid, e in fp.items()
            ]
            execute_values(
                cur,
                "INSERT INTO false_positives VALUES %s ON CONFLICT (id) DO NOTHING",
                rows,
            )
            logger.info("False positive list refreshed (%d entries)", len(rows))
        else:
            logger.warning(
                "False positive list not returned (%s); using stored list.",
                fp.get("query_status") if isinstance(fp, dict) else "unexpected format",
            )
    except (requests.RequestException, ValueError) as exc:
        logger.error("Could not refresh false positive list (using stored list): %s", exc)


def apply_false_positives(cur):
    cur.execute(
        """
        DELETE FROM ioc_url_links WHERE ioc_id IN (
            SELECT t.id FROM threatfox_iocs t JOIN false_positives f
            ON lower(t.ioc_value) = lower(f.entry_value))
        """
    )
    cur.execute(
        """
        DELETE FROM threatfox_iocs t USING false_positives f
        WHERE lower(t.ioc_value) = lower(f.entry_value)
        """
    )
    removed_tf = cur.rowcount

    cur.execute(
        """
        CREATE TEMP TABLE fp_urls ON COMMIT DROP AS
        SELECT u.url FROM urlhaus_urls u JOIN false_positives f ON u.url = f.entry_value
        UNION
        SELECT u.url FROM urlhaus_urls u JOIN false_positives f
            ON f.entry_type = 'domain' AND lower(u.host) = lower(f.entry_value)
        """
    )
    cur.execute("DELETE FROM ioc_url_links WHERE url IN (SELECT url FROM fp_urls)")
    cur.execute("UPDATE threatfox_iocs SET url = NULL WHERE url IN (SELECT url FROM fp_urls)")
    cur.execute("DELETE FROM urlhaus_urls WHERE url IN (SELECT url FROM fp_urls)")
    removed_uh = cur.rowcount

    logger.info("False positives removed: %d from ThreatFox, %d from URLhaus", removed_tf, removed_uh)


def run_transform():
    runs = sorted(p for p in RAW_DATA_DIR.iterdir() if p.is_dir())
    if not runs:
        logger.warning("No raw data folders found; skipping transform.")
        return
    run_dir = runs[-1]
    logger.info("Starting transform for %s ...", run_dir.name)

    con = get_conn()
    try:
        with con:
            with con.cursor() as cur:
                cur.execute(SCHEMA)
                load_urlhaus(cur, run_dir)
                load_threatfox(cur, run_dir)
                link_sources(cur)
                refresh_false_positives(cur)
                apply_false_positives(cur)
                counts = []
                for table in [
                    "urlhaus_urls",
                    "threatfox_iocs",
                    "malware_families",
                    "ioc_url_links",
                    "false_positives",
                ]:
                    cur.execute(f"SELECT COUNT(*) FROM {table}")
                    counts.append(f"{table}={cur.fetchone()[0]}")
                logger.info("Transform finished: %s", ", ".join(counts))
    finally:
        con.close()


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    run_transform()