"""Graph definitions, RRDtool argument builders, and dashboard manifest generation."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import html
import json
from pathlib import Path
from typing import Callable

from .rrd import (
    escape_rrd_path,
    escape_rrd_text,
    render_graph,
    write_atomic_text,
)
from .scraper import Sample

# Timeframe key -> (rrdtool --start, human label, minimum re-render interval in seconds)
TIMEFRAMES: dict[str, tuple[str, str, int]] = {
    "1h":  ("-1h",  "Last Hour",     0),
    "24h": ("-24h", "Last 24 Hours", 0),
    "7d":  ("-7d",  "Last 7 Days",   300),
    "30d": ("-30d", "Last 30 Days",  900),
    "1y":  ("-1y",  "Last Year",     3600),
}

OK_AUTH_RESULTS = frozenset({"ok", "pinned", "enroll"})

# High-contrast qualitative color palette shared across all charts (hex without '#')
PALETTE = (
    "2563eb",  # blue
    "e11d48",  # crimson
    "16a34a",  # green
    "d97706",  # amber
    "7c3aed",  # violet
    "0891b2",  # cyan
    "db2777",  # magenta
    "65a30d",  # lime
    "0284c7",  # sky
    "ea580c",  # orange
    "4f46e5",  # indigo
    "475569",  # slate
)


@dataclass(frozen=True)
class SeriesMeta:
    key: str
    name: str
    labels: dict[str, str]
    ds_type: str
    rrd_file: str  # filename relative to rrd_dir


@dataclass(frozen=True)
class GraphSpec:
    id: str
    section: str  # "openresty" or "mailproxy"
    title: str
    description: str
    help: str
    vlabel: str
    rate_per_minute: bool
    stacked: bool
    is_binary_status: bool
    selector: Callable[[SeriesMeta], bool]
    label_fn: Callable[[SeriesMeta], str]


GRAPH_SPECS: tuple[GraphSpec, ...] = (
    # ── OpenResty ────────────────────────────────────────────────────────────
    GraphSpec(
        id="openresty_auth_ok",
        section="openresty",
        title="OpenResty Auth — Successful",
        description="Successful HTTP/OWA/ActiveSync authentications by method.",
        help=(
            "Metric: msxproxy_auth_total (result in ok, pinned, enroll).\n"
            "• ok: freshly authenticated via Keycloak/OIDC or NTLM\n"
            "• pinned: reused an already-authenticated NTLM/OWA keepalive socket\n"
            "• enroll: ActiveSync client redirected to DeviceID enrollment\n"
            "• bearer_msx / bearer_local: OAuth2 Bearer tokens validated via Exchange or local Keycloak"
        ),
        vlabel="req / min",
        rate_per_minute=True,
        stacked=True,
        is_binary_status=False,
        selector=lambda s: (
            s.name == "msxproxy_auth_total"
            and s.labels.get("result", "") in OK_AUTH_RESULTS
        ),
        label_fn=lambda s: f"{s.labels.get('method', '?')} ({s.labels.get('result', '?')})",
    ),
    GraphSpec(
        id="openresty_auth_err",
        section="openresty",
        title="OpenResty Auth — Failures & Denials",
        description="Rejected, rate-limited, and errored OpenResty authentication attempts.",
        help=(
            "Metric: msxproxy_auth_total (non-ok results).\n"
            "• 401: invalid/expired credentials or missing token\n"
            "• 403: forbidden (e.g. external NTLM/Negotiate blocked or untrusted network)\n"
            "• 429: blocked by OpenResty auth-failure rate limiter\n"
            "• 500: upstream Keycloak or s4u2api error"
        ),
        vlabel="req / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: (
            s.name == "msxproxy_auth_total"
            and s.labels.get("result", "") not in OK_AUTH_RESULTS
        ),
        label_fn=lambda s: f"{s.labels.get('method', '?')} ({s.labels.get('result', '?')})",
    ),
    GraphSpec(
        id="openresty_auth_cache",
        section="openresty",
        title="OpenResty Basic Auth Cache",
        description="Encrypted Basic auth cache lookups (hits vs. misses).",
        help=(
            "Metric: msxproxy_auth_cache_total.\n"
            "Tracks lookups in ngx.shared.auth_cache for Basic auth credentials.\n"
            "High hit ratio reduces ROPC calls to Keycloak and Kerberos ticket requests to s4u2api."
        ),
        vlabel="lookups / min",
        rate_per_minute=True,
        stacked=True,
        is_binary_status=False,
        selector=lambda s: s.name == "msxproxy_auth_cache_total",
        label_fn=lambda s: f"cache {s.labels.get('result', '?')}",
    ),
    GraphSpec(
        id="openresty_s4u2api",
        section="openresty",
        title="OpenResty s4u2api Requests",
        description="Kerberos S4U2Proxy impersonation requests sent to s4u2api.",
        help=(
            "Metric: msxproxy_s4u2api_requests_total.\n"
            "Counts Kerberos S4U2Self/S4U2Proxy ticket requests from OpenResty to the local s4u2api daemon.\n"
            "Spikes in 'error' indicate KDC/keytab/Valkey or s4u2api availability issues."
        ),
        vlabel="req / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: s.name == "msxproxy_s4u2api_requests_total",
        label_fn=lambda s: f"s4u2api {s.labels.get('result', '?')}",
    ),
    GraphSpec(
        id="openresty_security",
        section="openresty",
        title="OpenResty Rate-Limit & CrowdSec",
        description="Auth-failure IP bans and CrowdSec ban/CAPTCHA responses.",
        help=(
            "Metrics: msxproxy_ratelimit_bans_total, msxproxy_crowdsec_blocks_total.\n"
            "• ratelimit ban: IP temporarily banned after repeated auth failures (ratelimit.lua)\n"
            "• crowdsec ban / captcha: Keycloak rejected login due to CrowdSec bouncer decision"
        ),
        vlabel="events / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: s.name in (
            "msxproxy_ratelimit_bans_total",
            "msxproxy_crowdsec_blocks_total",
        ),
        label_fn=lambda s: (
            "ratelimit ban"
            if s.name == "msxproxy_ratelimit_bans_total"
            else f"crowdsec {s.labels.get('type', '?')}"
        ),
    ),
    GraphSpec(
        id="openresty_nginx_ratelimit",
        section="openresty",
        title="OpenResty Nginx Request/Conn Limits",
        description="Per-IP nginx limit_req and limit_conn delayed/rejected events.",
        help=(
            "Metric: msxproxy_nginx_ratelimit_total (from $limit_req_status & $limit_conn_status).\n"
            "• req (delayed): request paced to smooth a burst\n"
            "• req / conn (rejected): request rejected with HTTP 429\n"
            "• *_dry_run: would have been delayed/rejected if dry_run were off"
        ),
        vlabel="events / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: s.name == "msxproxy_nginx_ratelimit_total",
        label_fn=lambda s: f"{s.labels.get('type', '?')} ({s.labels.get('status', '?')})",
    ),
    GraphSpec(
        id="openresty_owa_slo",
        section="openresty",
        title="OpenResty OWA Back-Channel Logout (SLO)",
        description="OIDC Back-Channel Logout requests handled for OWA.",
        help=(
            "Metric: msxproxy_owa_slo_total.\n"
            "Tracks server-to-server OIDC Back-Channel Logout POSTs from Keycloak to /owa/backchannel-logout.\n"
            "• ok: logout token verified and OWA session revoked\n"
            "• invalid: malformed or unverifiable logout_token\n"
            "• error: internal/JWKS failure while processing logout"
        ),
        vlabel="req / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: s.name == "msxproxy_owa_slo_total",
        label_fn=lambda s: f"slo {s.labels.get('result', '?')}",
    ),
    # ── Mailproxy ────────────────────────────────────────────────────────────
    GraphSpec(
        id="mailproxy_conn_active",
        section="mailproxy",
        title="Mailproxy Active Connections",
        description="Currently open IMAP and SMTP client connections.",
        help=(
            "Metric: mailproxy_connections_active (GAUGE).\n"
            "Instantaneous number of open client sockets across all mailproxy workers."
        ),
        vlabel="connections",
        rate_per_minute=False,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: s.name == "mailproxy_connections_active",
        label_fn=lambda s: s.labels.get("protocol", "?").upper(),
    ),
    GraphSpec(
        id="mailproxy_conn_rate",
        section="mailproxy",
        title="Mailproxy New Connections Rate",
        description="Rate of newly accepted IMAP and SMTP client connections.",
        help=(
            "Metric: mailproxy_connections_total.\n"
            "Rate of new TCP connections accepted on IMAP (143/993) and SMTP (587/465)."
        ),
        vlabel="conn / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: s.name == "mailproxy_connections_total",
        label_fn=lambda s: s.labels.get("protocol", "?").upper(),
    ),
    GraphSpec(
        id="mailproxy_auth_imap",
        section="mailproxy",
        title="Mailproxy Auth — IMAP",
        description="IMAP client authentication outcomes.",
        help=(
            "Metric: mailproxy_auth_total{protocol=\"imap\"}.\n"
            "• ok: authenticated via XOAUTH2 or trusted-network password\n"
            "• failed: wrong password or rejected OAuth2 token\n"
            "• trusted_network_denied: password auth attempted from outside trusted_networks\n"
            "• ratelimited: blocked by mailproxy IP rate limiter\n"
            "• error: upstream OIDC/Keycloak error"
        ),
        vlabel="auth / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: (
            s.name == "mailproxy_auth_total" and s.labels.get("protocol") == "imap"
        ),
        label_fn=lambda s: s.labels.get("result", "?"),
    ),
    GraphSpec(
        id="mailproxy_auth_smtp",
        section="mailproxy",
        title="Mailproxy Auth — SMTP",
        description="SMTP client authentication outcomes.",
        help=(
            "Metric: mailproxy_auth_total{protocol=\"smtp\"}.\n"
            "• ok: authenticated via XOAUTH2 or trusted-network password\n"
            "• failed: wrong password or rejected OAuth2 token\n"
            "• trusted_network_denied: password auth attempted from outside trusted_networks\n"
            "• ratelimited: blocked by mailproxy IP rate limiter\n"
            "• error: upstream OIDC/Keycloak error"
        ),
        vlabel="auth / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: (
            s.name == "mailproxy_auth_total" and s.labels.get("protocol") == "smtp"
        ),
        label_fn=lambda s: s.labels.get("result", "?"),
    ),
    GraphSpec(
        id="mailproxy_errors_bans",
        section="mailproxy",
        title="Mailproxy Backend Errors & Bans",
        description="Exchange backend connection/GSSAPI errors and IP rate-limit bans.",
        help=(
            "Metrics: mailproxy_backend_errors_total, mailproxy_ratelimit_bans_total.\n"
            "• IMAP/SMTP backend err: failed to connect or GSSAPI-authenticate to an Exchange backend\n"
            "• ratelimit ban: client IP banned after repeated mailproxy auth failures"
        ),
        vlabel="events / min",
        rate_per_minute=True,
        stacked=False,
        is_binary_status=False,
        selector=lambda s: s.name in (
            "mailproxy_backend_errors_total",
            "mailproxy_ratelimit_bans_total",
        ),
        label_fn=lambda s: (
            "ratelimit ban"
            if s.name == "mailproxy_ratelimit_bans_total"
            else f"{s.labels.get('protocol', '?').upper()} backend err"
        ),
    ),
    GraphSpec(
        id="mailproxy_backend_up",
        section="mailproxy",
        title="Mailproxy Backend Health (UP=1 / DOWN=0)",
        description="Health status of configured Exchange IMAP and SMTP backends.",
        help=(
            "Metric: mailproxy_backend_up (GAUGE: 1=UP, 0=DOWN).\n"
            "Reflects active TCP health checks run by mailproxy's load balancer."
        ),
        vlabel="UP (1) / DOWN (0)",
        rate_per_minute=False,
        stacked=False,
        is_binary_status=True,
        selector=lambda s: s.name == "mailproxy_backend_up",
        label_fn=lambda s: f"{s.labels.get('pool', '?')}: {s.labels.get('backend', '?')}",
    ),
)


def build_rrd_graph_args(
    spec: GraphSpec,
    series_list: list[SeriesMeta],
    rrd_dir: Path,
    timeframe_key: str,
    img_format: str = "svg",
) -> list[str]:
    """Construct the `rrdtool graph` CLI argument list for a single graph."""
    start_spec, tf_label, _ = TIMEFRAMES[timeframe_key]
    fmt = img_format.upper()

    args: list[str] = [
        "--imgformat", fmt,
        "--width", "560",
        "--height", "165",
        "--start", start_spec,
        "--end", "now",
        "--title", f"{spec.title} ({tf_label})",
        "--vertical-label", spec.vlabel,
        "--lower-limit", "0",
        "--border", "0",
        "--font", "DEFAULT:9:Sans",
        "--font", "TITLE:10.5:Sans",
        "--font", "LEGEND:8.5:Monospace",
        "--color", "BACK#ffffff",
        "--color", "CANVAS#f9fafb",
        "--color", "FONT#1f2937",
        "--color", "AXIS#9ca3af",
        "--color", "GRID#e5e7eb",
        "--color", "MGRID#d1d5db",
        "--color", "FRAME#e5e7eb",
        "--color", "SHADEA#ffffff",
        "--color", "SHADEB#ffffff",
    ]

    if spec.is_binary_status:
        args.extend(["--upper-limit", "1.15", "--rigid"])
    else:
        args.append("--slope-mode")

    args.append("COMMENT:Series                        Cur       Avg       Max\\n")

    for idx, sm in enumerate(series_list):
        rrd_path = escape_rrd_path(rrd_dir / sm.rrd_file)
        raw_var = f"r{idx}"
        val_var = f"v{idx}"
        args.append(f"DEF:{raw_var}={rrd_path}:v:AVERAGE")

        if spec.stacked:
            # Replace NaN with 0 inside stacked areas so missing series do not hide upper layers.
            if spec.rate_per_minute:
                args.append(f"CDEF:{val_var}={raw_var},UN,0,{raw_var},IF,60,*")
            else:
                args.append(f"CDEF:{val_var}={raw_var},UN,0,{raw_var},IF")
        elif spec.rate_per_minute:
            args.append(f"CDEF:{val_var}={raw_var},60,*")
        else:
            args.append(f"CDEF:{val_var}={raw_var}")

        label_text = spec.label_fn(sm)[:26].ljust(26)
        safe_label = escape_rrd_text(label_text)
        color = PALETTE[idx % len(PALETTE)]

        if spec.stacked:
            stack_suffix = ":STACK" if idx > 0 else ""
            args.append(f"AREA:{val_var}#{color}cc:{safe_label}{stack_suffix}")
        else:
            args.append(f"LINE2:{val_var}#{color}:{safe_label}")

        args.extend([
            f"GPRINT:{val_var}:LAST:%8.2lf",
            f"GPRINT:{val_var}:AVERAGE:%8.2lf",
            f"GPRINT:{val_var}:MAX:%8.2lf\\n",
        ])

    return args


def render_placeholder_svg(title: str, tf_label: str) -> str:
    """Clean SVG placeholder when a graph has no recorded series yet."""
    safe_title = html.escape(f"{title} ({tf_label})")
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 660 245" width="660" height="245">
  <rect width="660" height="245" fill="#ffffff"/>
  <text x="330" y="26" text-anchor="middle" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" font-weight="600" fill="#1f2937">{safe_title}</text>
  <rect x="44" y="42" width="584" height="165" rx="4" fill="#f9fafb" stroke="#e5e7eb" stroke-width="1"/>
  <text x="336" y="130" text-anchor="middle" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif" font-size="13" fill="#6b7280">No events recorded yet</text>
</svg>
"""


def render_all_graphs(
    series_registry: dict[str, SeriesMeta],
    rrd_dir: Path,
    graphs_dir: Path,
    timeframes_to_render: list[str],
    img_format: str = "svg",
    rrdtool_bin: str = "rrdtool",
) -> None:
    """Render all configured graphs for the requested timeframes."""
    ext = img_format.lower()
    all_series = sorted(series_registry.values(), key=lambda s: s.key)

    for tf_key in timeframes_to_render:
        _, tf_label, _ = TIMEFRAMES[tf_key]
        tf_dir = graphs_dir / tf_key

        for spec in GRAPH_SPECS:
            matched = [
                sm for sm in all_series
                if spec.selector(sm) and (rrd_dir / sm.rrd_file).exists()
            ]
            out_path = tf_dir / f"{spec.id}.{ext}"

            if not matched:
                if ext == "svg":
                    write_atomic_text(out_path, render_placeholder_svg(spec.title, tf_label))
                else:
                    args = [
                        "--imgformat", "PNG",
                        "--width", "560",
                        "--height", "165",
                        "--start", TIMEFRAMES[tf_key][0],
                        "--end", "now",
                        "--title", f"{spec.title} ({tf_label})",
                        "--vertical-label", spec.vlabel,
                        "--lower-limit", "0",
                        "--upper-limit", "1",
                        "--border", "0",
                        "--color", "BACK#ffffff",
                        "--color", "CANVAS#f9fafb",
                        "--color", "FONT#1f2937",
                        "COMMENT:No events recorded yet\\n",
                    ]
                    render_graph(out_path, args, rrdtool_bin=rrdtool_bin)
                continue

            args = build_rrd_graph_args(
                spec=spec,
                series_list=matched,
                rrd_dir=rrd_dir,
                timeframe_key=tf_key,
                img_format=ext,
            )
            render_graph(out_path, args, rrdtool_bin=rrdtool_bin)


def build_summary(samples: list[Sample]) -> dict[str, object]:
    """Compute live KPI summary values from the latest scraped samples."""
    imap_active = 0
    smtp_active = 0
    backends_up = 0
    backends_total = 0
    mail_backends: list[dict[str, object]] = []
    cache_hit = 0.0
    cache_miss = 0.0
    openresty_bans = 0
    mailproxy_bans = 0
    crowdsec_blocks = 0

    for s in samples:
        if s.name == "mailproxy_connections_active":
            proto = s.labels.get("protocol")
            if proto == "imap":
                imap_active = int(s.value)
            elif proto == "smtp":
                smtp_active = int(s.value)
        elif s.name == "mailproxy_backend_up":
            backends_total += 1
            is_up = s.value >= 1.0
            if is_up:
                backends_up += 1
            mail_backends.append({
                "pool": s.labels.get("pool", "?"),
                "backend": s.labels.get("backend", "?"),
                "up": is_up,
            })
        elif s.name == "msxproxy_auth_cache_total":
            res = s.labels.get("result")
            if res == "hit":
                cache_hit += s.value
            elif res == "miss":
                cache_miss += s.value
        elif s.name == "msxproxy_ratelimit_bans_total":
            openresty_bans += int(s.value)
        elif s.name == "mailproxy_ratelimit_bans_total":
            mailproxy_bans += int(s.value)
        elif s.name == "msxproxy_crowdsec_blocks_total":
            crowdsec_blocks += int(s.value)

    mail_backends.sort(key=lambda b: (str(b["pool"]), str(b["backend"])))
    cache_total = cache_hit + cache_miss
    cache_hit_pct = round((cache_hit / cache_total) * 100.0, 1) if cache_total > 0 else None

    return {
        "imap_active": imap_active,
        "smtp_active": smtp_active,
        "backends_up": backends_up,
        "backends_total": backends_total,
        "mail_backends": mail_backends,
        "auth_cache_hit_pct": cache_hit_pct,
        "openresty_bans_total": openresty_bans,
        "mailproxy_bans_total": mailproxy_bans,
        "crowdsec_blocks_total": crowdsec_blocks,
    }


def write_manifest(
    graphs_dir: Path,
    scrape_status: dict[str, dict[str, object]],
    summary: dict[str, object],
    img_format: str = "svg",
) -> None:
    """Atomically write graphs/manifest.json for the HTML dashboard."""
    payload = {
        "updated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "format": img_format.lower(),
        "timeframes": [
            {"key": k, "label": v[1]} for k, v in TIMEFRAMES.items()
        ],
        "scrape_status": scrape_status,
        "summary": summary,
        "graphs": [
            {
                "id": spec.id,
                "section": spec.section,
                "title": spec.title,
                "description": spec.description,
                "help": spec.help,
            }
            for spec in GRAPH_SPECS
        ],
    }
    write_atomic_text(graphs_dir / "manifest.json", json.dumps(payload, indent=2) + "\n")
