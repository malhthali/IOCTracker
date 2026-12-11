import time
import streamlit as st
import pandas as pd
import plotly.express as px
from analytics import load_threat_data

st.set_page_config(page_title="Real-Time IOC Tracker", page_icon="🛡️", layout="wide")

# Dark Cyber Styling (Colors & Card Borders Only)
st.markdown(
    """
    <style>
    .cyber-header {
        background: linear-gradient(135deg, #0F172A 0%, #111827 60%, #091E2C 100%);
        border: 1px solid rgba(0, 212, 255, 0.35);
        border-left: 5px solid #00D4FF;
        border-radius: 12px;
        padding: 1.2rem 1.5rem;
        margin-bottom: 1rem;
    }
    .cyber-title {
        color: #F8FAFC;
        font-size: 1.8rem;
        font-weight: 700;
        margin: 0;
    }
    .cyber-subtitle {
        color: #38BDF8;
        font-size: 0.95rem;
        margin-top: 0.3rem;
        margin-bottom: 0;
    }
    div[data-testid="stMetric"] {
        background: #111827;
        border: 1px solid rgba(0, 212, 255, 0.3);
        border-radius: 10px;
        padding: 15px 18px;
    }
    div[data-testid="stMetricLabel"] p {
        color: #94A3B8 !important;
        font-weight: 600 !important;
    }
    div[data-testid="stMetricValue"] div {
        color: #00D4FF !important;
        font-weight: 700 !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class="cyber-header">
        <p class="cyber-title">🛡️ Real-Time IOC Tracker — Threat Intelligence Dashboard</p>
        <p class="cyber-subtitle">Automated Data Engineering Pipeline integrating Abuse.ch URLhaus &amp; ThreatFox</p>
    </div>
    """,
    unsafe_allow_html=True,
)

urls_df, iocs_df, links_df, data_mode = load_threat_data()

# Live freshness indicator: how recent is the newest IOC stored in the database
now_utc = pd.Timestamp.now(tz="UTC").tz_localize(None)
newest_ioc = iocs_df["first_seen"].max() if not iocs_df.empty else None
if newest_ioc is not None and pd.notna(newest_ioc):
    newest_ioc = pd.Timestamp(newest_ioc)
    if newest_ioc.tzinfo is not None:
        newest_ioc = newest_ioc.tz_convert("UTC").tz_localize(None)
    minutes_ago = max(int((now_utc - newest_ioc).total_seconds() // 60), 0)
    freshness = f"Newest IOC in database: {newest_ioc:%Y-%m-%d %H:%M} UTC ({minutes_ago} min ago)"
else:
    freshness = "Newest IOC in database: n/a"
st.info(
    f"**Pipeline Status:** {data_mode}  \n"
    f"**{freshness}** · Pipeline refresh cycle: every 15 minutes · "
    f"Dashboard loaded at {now_utc:%H:%M:%S} UTC"
)

# Sidebar Filters (Mapped directly to Team Database Columns)
st.sidebar.header("🔍 Interactive Filters")
all_countries = sorted(urls_df["country"].dropna().unique().tolist()) if not urls_df.empty else []
all_tlds = sorted(urls_df["tld"].dropna().unique().tolist()) if not urls_df.empty else []
all_statuses = sorted(urls_df["url_status"].dropna().unique().tolist()) if not urls_df.empty else []
all_malware = sorted(iocs_df["malware_family"].dropna().unique().tolist()) if not iocs_df.empty else []

date_series = pd.concat([
    urls_df["date_added"].dropna() if not urls_df.empty else pd.Series(dtype="datetime64[ns]"),
    iocs_df["first_seen"].dropna() if not iocs_df.empty else pd.Series(dtype="datetime64[ns]")
])
min_date = date_series.min().date() if not date_series.empty else pd.Timestamp.utcnow().date()
max_date = date_series.max().date() if not date_series.empty else pd.Timestamp.utcnow().date()

selected_countries = st.sidebar.multiselect("1. Country (URLhaus)", options=all_countries, default=[])
selected_tlds = st.sidebar.multiselect("2. Top-Level Domain (TLD)", options=all_tlds, default=[])
selected_malware = st.sidebar.multiselect("3. Malware Family (ThreatFox)", options=all_malware, default=[])
selected_dates = st.sidebar.date_input("4. Date Range", value=(min_date, max_date), min_value=min_date, max_value=max_date)
selected_status = st.sidebar.multiselect("5. URL Status (Optional)", options=all_statuses, default=[])

st.sidebar.divider()
st.sidebar.header("⚙️ Display Options")
hide_unknown = st.sidebar.checkbox("Hide 'Unknown' malware in charts", value=True)
hide_ip_tld = st.sidebar.checkbox("Hide IP-only hosts in TLD chart", value=True)
# Auto-refresh matches the pipeline cycle: new data arrives every 15 minutes
REFRESH_MINUTES = 15
auto_refresh = st.sidebar.checkbox(f"Auto-refresh every {REFRESH_MINUTES} minutes", value=True)
refresh_status = st.sidebar.empty()

f_urls = urls_df.copy()
if not f_urls.empty:
    if selected_countries:
        f_urls = f_urls[f_urls["country"].isin(selected_countries)]
    if selected_tlds:
        f_urls = f_urls[f_urls["tld"].isin(selected_tlds)]
    if selected_status:
        f_urls = f_urls[f_urls["url_status"].isin(selected_status)]
    if isinstance(selected_dates, tuple) and len(selected_dates) == 2:
        f_urls = f_urls[(f_urls["date_added"].dt.date >= selected_dates[0]) & (f_urls["date_added"].dt.date <= selected_dates[1])]

f_iocs = iocs_df.copy()
if not f_iocs.empty:
    if selected_malware:
        f_iocs = f_iocs[f_iocs["malware_family"].isin(selected_malware)]
    if isinstance(selected_dates, tuple) and len(selected_dates) == 2:
        f_iocs = f_iocs[(f_iocs["first_seen"].dt.date >= selected_dates[0]) & (f_iocs["first_seen"].dt.date <= selected_dates[1])]

f_links = links_df.copy()
if not f_links.empty:
    if selected_countries:
        f_links = f_links[f_links["country"].isin(selected_countries)]
    if selected_tlds:
        f_links = f_links[f_links["tld"].isin(selected_tlds)]
    if selected_malware:
        f_links = f_links[f_links["malware_family"].isin(selected_malware)]

# 4 KPI Metrics from Team Tables
col1, col2, col3, col4 = st.columns(4)
col1.metric("Malicious URLs (URLhaus)", f"{len(f_urls):,}")
col2.metric("ThreatFox IOCs", f"{len(f_iocs):,}")
col3.metric("Malware Families", f"{f_iocs['malware_family'].nunique() if not f_iocs.empty else 0:,}")
col4.metric("Cross-Platform Linked IOCs", f"{len(f_links):,}")

CYBER_SCALE = ["#003566", "#0077B6", "#00B4D8", "#00D4FF", "#00FFA3"]
CYBER_DISCRETE = ["#00D4FF", "#00FFA3", "#38BDF8", "#818CF8", "#C084FC", "#F472B6", "#2DD4BF", "#60A5FA", "#A78BFA", "#34D399"]


def style_cyber_fig(fig):
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(17, 24, 39, 0.75)",
        plot_bgcolor="rgba(10, 14, 23, 0.45)",
        font=dict(color="#E2E8F0"),
        title_font=dict(size=16, color="#F8FAFC"),
    )
    return fig


st.divider()

# 1. Hosting Infrastructure Analysis (urlhaus_urls)
st.subheader("Hosting Infrastructure Analysis (Countries, ASNs & TLDs)")
tab_country, tab_asn, tab_tld = st.tabs(["Top Countries", "Top ASNs", "Top TLDs"])

def known_values(series):
    """Drop empty / 'Unknown' values (URLs from the database dump have no country or ASN)."""
    clean = series.fillna("").astype(str).str.strip()
    known = clean[(clean != "") & (~clean.str.lower().isin(["unknown", "none", "nan"]))]
    missing_share = (1 - len(known) / len(clean)) * 100 if len(clean) else 0
    return known, missing_share

with tab_country:
    if not f_urls.empty:
        countries, missing_c = known_values(f_urls["country"])
        if not countries.empty:
            top_c = countries.value_counts().head(10).reset_index()
            top_c.columns = ["Country", "Malicious URLs"]
            fig_c = px.bar(top_c, x="Country", y="Malicious URLs", color="Malicious URLs", color_continuous_scale=CYBER_SCALE, title="Top Hosting Countries")
            st.plotly_chart(style_cyber_fig(fig_c), use_container_width=True)
        else:
            st.info("None of the matching URLs has a known country.")
        st.caption(f"💡 **Data quality note:** {missing_c:.1f}% of the selected URLs have no country. "
                   "Most come from the URLhaus database dump, which has no country/IP/ASN columns, "
                   "so they are left out of this chart.")
    else:
        st.warning("No URLhaus records match the selected filters.")

with tab_asn:
    if not f_urls.empty:
        asns, missing_a = known_values(f_urls["asn"])
        if not asns.empty:
            top_a = asns.value_counts().head(10).reset_index()
            top_a.columns = ["ASN", "Malicious URLs"]
            fig_a = px.bar(top_a, x="ASN", y="Malicious URLs", color="Malicious URLs", color_continuous_scale=CYBER_SCALE, title="Top Hosting ASNs")
            st.plotly_chart(style_cyber_fig(fig_a), use_container_width=True)
        else:
            st.info("None of the matching URLs has a known ASN.")
        st.caption(f"💡 **Data quality note:** {missing_a:.1f}% of the selected URLs have no ASN (mostly database-dump rows), "
                   "so they are left out of this chart.")
    else:
        st.warning("No ASN records match the selected filters.")

with tab_tld:
    if not f_urls.empty:
        tld_values = f_urls["tld"].fillna("IP Address (No TLD)").astype(str)
        is_ip = tld_values.str.startswith("IP Address")
        ip_share = is_ip.mean() * 100
        if hide_ip_tld:
            tld_values = tld_values[~is_ip]
        if not tld_values.empty:
            top_t = tld_values.value_counts().head(10).reset_index()
            top_t.columns = ["TLD", "Malicious URLs"]
            fig_t = px.bar(top_t, x="TLD", y="Malicious URLs", color="Malicious URLs", color_continuous_scale=CYBER_SCALE, title="Top Malicious TLDs (domain-based URLs)")
            st.plotly_chart(style_cyber_fig(fig_t), use_container_width=True)
        else:
            st.info("All matching URLs are hosted on raw IP addresses (no domain/TLD).")
        st.caption(f"💡 **Insight:** {ip_share:.1f}% of the selected malicious URLs are hosted directly on an IP address with no domain name, "
                   "so attackers avoid registering domains that could be taken down.")
        domain_hosts = f_urls.loc[f_urls["tld"].notna(), "host"].dropna().astype(str).str.lower()
        if not domain_hosts.empty:
            top_host = domain_hosts.value_counts().head(1)
            host_name, host_count = top_host.index[0], int(top_host.iloc[0])
            host_share = host_count / len(domain_hosts) * 100
            st.caption(f"💡 **Insight:** {host_share:.1f}% of the domain-based malicious URLs ({host_count:,}) are hosted on "
                       f"**{host_name}**. Attackers abuse trusted platforms (code hosting, file sharing, chat CDNs) "
                       "because they are rarely blocked.")
    else:
        st.warning("No TLD records match the selected filters.")

st.divider()

# 2. Most Active Malware Families (threatfox_iocs + malware_families)
st.subheader("Most Active Malware Families (ThreatFox)")
chart_iocs = f_iocs
if not f_iocs.empty and hide_unknown:
    is_unknown = f_iocs["malware_family"].fillna("Unknown").str.lower().str.startswith("unknown")
    unknown_share = is_unknown.mean() * 100
    chart_iocs = f_iocs[~is_unknown]
    st.caption(f"💡 **Data quality note:** {unknown_share:.1f}% of the selected ThreatFox IOCs have no identified malware family "
               "('Unknown ...' labels from the source). They are hidden below so the known families can be compared.")
if not chart_iocs.empty:
    top_m = chart_iocs["malware_family"].value_counts().head(10).reset_index()
    top_m.columns = ["Malware Family", "IOC Count"]
    c_left, c_right = st.columns([2, 1])
    with c_left:
        fig_m = px.bar(top_m, x="IOC Count", y="Malware Family", orientation="h", color="IOC Count", color_continuous_scale=CYBER_SCALE, title="Top 10 Active Malware Families")
        fig_m.update_layout(yaxis={"categoryorder": "total ascending"})
        st.plotly_chart(style_cyber_fig(fig_m), use_container_width=True)
    with c_right:
        fig_p = px.pie(top_m, names="Malware Family", values="IOC Count", hole=0.45, color_discrete_sequence=CYBER_DISCRETE, title="Share of Top Malware")
        st.plotly_chart(style_cyber_fig(fig_p), use_container_width=True)
else:
    st.warning("No ThreatFox records match the selected filters.")

st.divider()

# Trend over time: new ThreatFox IOCs per day
st.subheader("New ThreatFox IOCs per Day (Trend)")
if not f_iocs.empty:
    daily = f_iocs.dropna(subset=["first_seen"]).copy()
    daily["Day"] = daily["first_seen"].dt.floor("D")
    trend = daily.groupby("Day").size().reset_index(name="New IOCs")
    fig_tr = px.line(trend, x="Day", y="New IOCs", markers=True, title="Daily volume of newly reported IOCs")
    fig_tr.update_traces(line_color="#00D4FF")
    st.plotly_chart(style_cyber_fig(fig_tr), use_container_width=True)
else:
    st.warning("No ThreatFox records match the selected filters.")

st.divider()

# 3. Cross-Platform Correlation (ioc_url_links)
st.subheader("Cross-Platform Correlation (Indicators in BOTH URLhaus & ThreatFox)")
st.caption("💡 **Analytical Insight:** Overlap between URLhaus and ThreatFox is selective because URLhaus tracks malware **distribution/download URLs**, whereas ThreatFox predominantly tracks **Command & Control (C2)** infrastructure—making both sources complementary.")

if not f_links.empty:
    st.success(f"Found {len(f_links)} verified link(s) across URLhaus and ThreatFox:")
    st.dataframe(f_links, use_container_width=True)
else:
    st.info("No linked indicators match the current filter selection.")

with st.expander("Explore Filtered Database Tables"):
    st.write("**URLhaus Table (`urlhaus_urls`):**")
    st.dataframe(f_urls.head(50), use_container_width=True)
    st.write("**ThreatFox Table (`threatfox_iocs`):**")
    st.dataframe(f_iocs.head(50), use_container_width=True)

# Auto-refresh: count down, then clear cached data and reload the page.
# The 1-second steps let filter clicks interrupt the wait immediately.
if auto_refresh:
    total = REFRESH_MINUTES * 60
    for remaining in range(total, 0, -1):
        mins, secs = divmod(remaining, 60)
        refresh_status.caption(f"🔄 Next auto-refresh in {mins:02d}:{secs:02d}")
        time.sleep(1)
    st.cache_data.clear()
    (getattr(st, "rerun", None) or st.experimental_rerun)()