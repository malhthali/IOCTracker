import os
import glob
import json
import pandas as pd
from dotenv import load_dotenv
from sqlalchemy import create_engine, text

load_dotenv(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".env")))


def get_db_engine():
    db_user = os.getenv("POSTGRES_USER", "postgres")
    db_pass = os.getenv("POSTGRES_PASSWORD", "postgres")
    db_host = os.getenv("POSTGRES_HOST", "localhost")
    db_port = os.getenv("POSTGRES_PORT", "5432")
    db_name = os.getenv("POSTGRES_DB", "threat_intel")
    url = f"postgresql+psycopg2://{db_user}:{db_pass}@{db_host}:{db_port}/{db_name}"
    return create_engine(url, pool_pre_ping=True)


def _load_from_postgres():
    engine = get_db_engine()
    with engine.connect() as conn:
        urls_query = text("""
            SELECT
                url,
                date_added,
                COALESCE(url_status, 'unknown') AS url_status,
                COALESCE(threat, 'malware_download') AS threat,
                COALESCE(host, 'Unknown') AS host,
                COALESCE(tld, 'IP Address (No TLD)') AS tld,
                COALESCE(ip_address, 'Unknown') AS ip_address,
                COALESCE(asn, 'Unknown') AS asn,
                COALESCE(country, 'Unknown') AS country
            FROM urlhaus_urls
        """)

        iocs_query = text("""
            SELECT
                t.id,
                t.ioc_value,
                COALESCE(t.ioc_type, 'unknown') AS ioc_type,
                COALESCE(t.threat_type, 'unknown') AS threat_type,
                COALESCE(t.confidence_level, 0) AS confidence_level,
                t.first_seen,
                t.last_seen,
                COALESCE(t.tags, '') AS tags,
                COALESCE(t.reporter, 'Anonymous') AS reporter,
                COALESCE(m.name, 'Unknown') AS malware_family
            FROM threatfox_iocs t
            LEFT JOIN malware_families m ON t.family_id = m.id
        """)

        links_query = text("""
            SELECT
                l.match_type,
                t.ioc_value AS threatfox_ioc,
                t.ioc_type,
                COALESCE(m.name, 'Unknown') AS malware_family,
                t.confidence_level,
                u.url AS urlhaus_url,
                u.url_status,
                COALESCE(u.country, 'Unknown') AS country,
                COALESCE(u.asn, 'Unknown') AS asn,
                COALESCE(u.tld, 'IP Address (No TLD)') AS tld,
                u.date_added
            FROM ioc_url_links l
            JOIN threatfox_iocs t ON l.ioc_id = t.id
            JOIN urlhaus_urls u ON l.url = u.url
            LEFT JOIN malware_families m ON t.family_id = m.id
        """)

        urls_df = pd.read_sql(urls_query, conn)
        iocs_df = pd.read_sql(iocs_query, conn)
        links_df = pd.read_sql(links_query, conn)

    return urls_df, iocs_df, links_df


def _load_from_local_json():
    base_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    pattern = os.path.join(base_dir, "data", "raw", "**", "threatfox_iocs.json")
    files = sorted(glob.glob(pattern, recursive=True))

    ioc_records = []
    if files:
        with open(files[-1], "r", encoding="utf-8") as f:
            payload = json.load(f)
        raw_items = payload.get("data", payload) if isinstance(payload, dict) else payload
        if isinstance(raw_items, list):
            for idx, item in enumerate(raw_items[:500]):
                tags_raw = item.get("tags") or []
                tags_str = ",".join(tags_raw) if isinstance(tags_raw, list) else str(tags_raw)
                ioc_records.append({
                    "id": item.get("id", idx),
                    "ioc_value": str(item.get("ioc", "")),
                    "ioc_type": item.get("ioc_type", "unknown"),
                    "threat_type": item.get("threat_type", "botnet_cc"),
                    "confidence_level": item.get("confidence_level", 75),
                    "first_seen": item.get("first_seen", pd.Timestamp.utcnow().strftime("%Y-%m-%d %H:%M:%S")),
                    "last_seen": item.get("last_seen"),
                    "tags": tags_str,
                    "reporter": item.get("reporter", "abuse_ch"),
                    "malware_family": item.get("malware_printable") or item.get("malware") or "Unknown",
                })

    if not ioc_records:
        ioc_records = [
            {"id": 101, "ioc_value": "http://malicious-drop.ru/payload.exe", "ioc_type": "url",
             "threat_type": "payload_delivery", "confidence_level": 95,
             "first_seen": "2026-11-28 10:00:00", "last_seen": "2026-11-30 12:00:00",
             "tags": "exe,stealer", "reporter": "researcher1", "malware_family": "AgentTesla"},
        ]

    iocs_df = pd.DataFrame(ioc_records)
    urls_df = pd.DataFrame([
        {"url": "http://malicious-drop.ru/payload.exe", "date_added": "2026-11-28 10:00:00",
         "url_status": "online", "threat": "malware_download", "host": "malicious-drop.ru",
         "tld": ".ru", "ip_address": "185.220.101.45", "asn": "AS12389", "country": "RU"}
    ])
    links_df = pd.DataFrame([
        {"match_type": "url", "threatfox_ioc": "http://malicious-drop.ru/payload.exe",
         "ioc_type": "url", "malware_family": "AgentTesla", "confidence_level": 95,
         "urlhaus_url": "http://malicious-drop.ru/payload.exe", "url_status": "online",
         "country": "RU", "asn": "AS12389", "tld": ".ru", "date_added": "2026-11-28 10:00:00"}
    ])
    return urls_df, iocs_df, links_df


def load_threat_data():
    try:
        urls_df, iocs_df, links_df = _load_from_postgres()
        mode = "PostgreSQL Live Database (Connected to Team Schema)"
    except Exception:
        urls_df, iocs_df, links_df = _load_from_local_json()
        mode = "Local JSON Preview Mode (Waiting for PostgreSQL ingestion)"

    if not urls_df.empty:
        urls_df["date_added"] = pd.to_datetime(urls_df["date_added"], errors="coerce").fillna(pd.Timestamp.utcnow())
    if not iocs_df.empty:
        iocs_df["first_seen"] = pd.to_datetime(iocs_df["first_seen"], errors="coerce").fillna(pd.Timestamp.utcnow())
    if not links_df.empty and "date_added" in links_df.columns:
        links_df["date_added"] = pd.to_datetime(links_df["date_added"], errors="coerce")

    return urls_df, iocs_df, links_df, mode