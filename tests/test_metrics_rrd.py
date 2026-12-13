"""Offline unit tests for metrics-rrd collector, RRD graph builder, and OpenResty dashboard config."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "metrics-rrd"))

from metrics_rrd.__main__ import run_cycle  # noqa: E402
from metrics_rrd.graphs import (  # noqa: E402
    GRAPH_SPECS,
    TIMEFRAMES,
    SeriesMeta,
    build_rrd_graph_args,
    build_summary,
)
from metrics_rrd.rrd import (  # noqa: E402
    ds_type_for_metric,
    series_filename,
    series_key,
)
from metrics_rrd.scraper import parse_prometheus  # noqa: E402

SAMPLE_OPENRESTY_METRICS = """\
# HELP msxproxy_auth_total Total authentication requests handled by OpenResty.
# TYPE msxproxy_auth_total counter
msxproxy_auth_total{method="basic",result="ok"} 42
msxproxy_auth_total{method="basic",result="enroll"} 3
msxproxy_auth_total{method="basic",result="401"} 7
msxproxy_auth_total{method="owa",result="ok"} 19
msxproxy_auth_total{method="owa",result="pinned"} 120
msxproxy_auth_total{method="bearer_msx",result="ok"} 15
msxproxy_auth_total{method="ntlm",result="403"} 2
msxproxy_auth_total{method="any",result="429"} 1
# HELP msxproxy_auth_cache_total Encrypted Basic auth cache lookups.
# TYPE msxproxy_auth_cache_total counter
msxproxy_auth_cache_total{result="hit"} 300
msxproxy_auth_cache_total{result="miss"} 100
# HELP msxproxy_s4u2api_requests_total Total Kerberos impersonation requests sent to s4u2api.
# TYPE msxproxy_s4u2api_requests_total counter
msxproxy_s4u2api_requests_total{result="ok"} 55
msxproxy_s4u2api_requests_total{result="error"} 1
# HELP msxproxy_ratelimit_bans_total Total IP bans triggered by the OpenResty rate limiter.
# TYPE msxproxy_ratelimit_bans_total counter
msxproxy_ratelimit_bans_total 4
# HELP msxproxy_nginx_ratelimit_total Total nginx limit_req and limit_conn non-PASSED events.
# TYPE msxproxy_nginx_ratelimit_total counter
msxproxy_nginx_ratelimit_total{status="delayed_dry_run",type="req"} 12
msxproxy_nginx_ratelimit_total{status="rejected_dry_run",type="req"} 3
# HELP msxproxy_crowdsec_blocks_total Total CrowdSec ban/CAPTCHA responses received from Keycloak.
# TYPE msxproxy_crowdsec_blocks_total counter
msxproxy_crowdsec_blocks_total{type="ban"} 2
msxproxy_crowdsec_blocks_total{type="captcha"} 5
# HELP msxproxy_owa_slo_total Total OWA OIDC Back-Channel Logout requests handled.
# TYPE msxproxy_owa_slo_total counter
msxproxy_owa_slo_total{result="ok"} 9
msxproxy_owa_slo_total{result="invalid"} 1
msxproxy_owa_slo_total{result="error"} 0
"""

SAMPLE_MAILPROXY_METRICS = """\
# HELP mailproxy_connections_total Total client connections accepted.
# TYPE mailproxy_connections_total counter
mailproxy_connections_total{protocol="imap"} 500
mailproxy_connections_total{protocol="smtp"} 120
# HELP mailproxy_connections_active Currently active client connections.
# TYPE mailproxy_connections_active gauge
mailproxy_connections_active{protocol="imap"} 18
mailproxy_connections_active{protocol="smtp"} 3
# HELP mailproxy_auth_total Client authentication outcomes.
# TYPE mailproxy_auth_total counter
mailproxy_auth_total{protocol="imap",result="ok"} 480
mailproxy_auth_total{protocol="imap",result="failed"} 12
mailproxy_auth_total{protocol="imap",result="trusted_network_denied"} 5
mailproxy_auth_total{protocol="imap",result="ratelimited"} 2
mailproxy_auth_total{protocol="imap",result="error"} 1
mailproxy_auth_total{protocol="smtp",result="ok"} 115
mailproxy_auth_total{protocol="smtp",result="failed"} 5
# HELP mailproxy_ratelimit_bans_total Total IP bans triggered by the mailproxy rate limiter.
# TYPE mailproxy_ratelimit_bans_total counter
mailproxy_ratelimit_bans_total 3
# HELP mailproxy_backend_errors_total Backend connection or GSSAPI auth failures.
# TYPE mailproxy_backend_errors_total counter
mailproxy_backend_errors_total{protocol="imap"} 2
mailproxy_backend_errors_total{protocol="smtp"} 0
# HELP mailproxy_backend_up Health status of Exchange backends (1=UP, 0=DOWN).
# TYPE mailproxy_backend_up gauge
mailproxy_backend_up{pool="imap",backend="ex19ms01.uni-graz.at:993"} 1
mailproxy_backend_up{pool="imap",backend="ex19ms02.uni-graz.at:993"} 0
mailproxy_backend_up{pool="smtp",backend="ex19ms01.uni-graz.at:587"} 1
"""


def test_parse_prometheus_handles_types_labels_and_escaping():
    payload = (
        '# HELP demo_total Demo counter\n'
        '# TYPE demo_total counter\n'
        'demo_total{a="x\\"y",b="line\\n1"} 12.5\n'
        'demo_gauge{host="10.0.0.1:443"} 1\n'
        'bad_nan NaN\n'
        'bad_inf +Inf\n'
    )
    samples = parse_prometheus(payload)
    assert len(samples) == 2

    s0 = samples[0]
    assert s0.name == "demo_total"
    assert s0.labels == {"a": 'x"y', "b": "line\n1"}
    assert s0.value == 12.5
    assert s0.metric_type == "counter"

    s1 = samples[1]
    assert s1.name == "demo_gauge"
    assert s1.labels == {"host": "10.0.0.1:443"}
    assert s1.value == 1.0
    assert s1.metric_type == "gauge"


def test_series_filename_is_safe_and_collision_resistant():
    f1 = series_filename("mailproxy_backend_up", {"pool": "imap", "backend": "ex01:993"})
    f2 = series_filename("mailproxy_backend_up", {"pool": "imap", "backend": "ex01_993"})
    f3 = series_filename("evil/../../metric", {"k": "../../etc/passwd"})

    assert f1 != f2
    for fname in (f1, f2, f3):
        assert fname.endswith(".rrd")
        assert "/" not in fname
        assert ".." not in fname
        assert ":" not in fname


def test_all_openresty_and_mailproxy_metrics_covered_by_graphs():
    samples = parse_prometheus(SAMPLE_OPENRESTY_METRICS) + parse_prometheus(SAMPLE_MAILPROXY_METRICS)
    metas = [
        SeriesMeta(
            key=series_key(s.name, s.labels),
            name=s.name,
            labels=s.labels,
            ds_type=ds_type_for_metric(s.metric_type),
            rrd_file=series_filename(s.name, s.labels),
        )
        for s in samples
    ]

    # Every scraped series must appear in at least one graph
    unmatched = [m.key for m in metas if not any(spec.selector(m) for spec in GRAPH_SPECS)]
    assert unmatched == [], f"Unmatched metrics: {unmatched}"

    # Every defined graph must match at least one series from the full sample set
    for spec in GRAPH_SPECS:
        matched = [m for m in metas if spec.selector(m)]
        assert matched, f"Graph {spec.id} matched no series"


def test_build_rrd_graph_args_stacked_and_binary(tmp_path: Path):
    spec_ok = next(g for g in GRAPH_SPECS if g.id == "openresty_auth_ok")
    spec_up = next(g for g in GRAPH_SPECS if g.id == "mailproxy_backend_up")

    s_ok = [
        SeriesMeta(
            key='msxproxy_auth_total{method="basic",result="ok"}',
            name="msxproxy_auth_total",
            labels={"method": "basic", "result": "ok"},
            ds_type="DERIVE",
            rrd_file="a.rrd",
        ),
        SeriesMeta(
            key='msxproxy_auth_total{method="owa",result="ok"}',
            name="msxproxy_auth_total",
            labels={"method": "owa", "result": "ok"},
            ds_type="DERIVE",
            rrd_file="b.rrd",
        ),
    ]
    args_ok = build_rrd_graph_args(spec_ok, s_ok, tmp_path, "24h", "svg")
    assert "--imgformat" in args_ok and "SVG" in args_ok
    assert any("CDEF:v0=r0,UN,0,r0,IF,60,*" == a for a in args_ok)
    assert any(a.startswith("AREA:v1#") and a.endswith(":STACK") for a in args_ok)

    s_up = [
        SeriesMeta(
            key='mailproxy_backend_up{backend="ex01:993",pool="imap"}',
            name="mailproxy_backend_up",
            labels={"pool": "imap", "backend": "ex01:993"},
            ds_type="GAUGE",
            rrd_file="up.rrd",
        ),
    ]
    args_up = build_rrd_graph_args(spec_up, s_up, tmp_path, "1h", "svg")
    assert "--upper-limit" in args_up
    assert "--rigid" in args_up
    assert "--slope-mode" not in args_up
    assert any(a.startswith("LINE2:v0#") and "ex01\\:993" in a for a in args_up)


def test_build_summary_kpis():
    samples = parse_prometheus(SAMPLE_OPENRESTY_METRICS) + parse_prometheus(SAMPLE_MAILPROXY_METRICS)
    summary = build_summary(samples)
    assert summary["imap_active"] == 18
    assert summary["smtp_active"] == 3
    assert summary["backends_up"] == 2
    assert summary["backends_total"] == 3
    assert summary["auth_cache_hit_pct"] == 75.0
    assert summary["openresty_bans_total"] == 4
    assert summary["mailproxy_bans_total"] == 3
    assert summary["crowdsec_blocks_total"] == 7


def _start_mock_metrics_server(payload: str) -> tuple[HTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = payload.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):  # noqa: A002
            return

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_port}/metrics"


def test_run_cycle_end_to_end_with_mock_rrdtool(tmp_path: Path):
    # Omit CrowdSec/bans from OpenResty payload to also exercise placeholder SVG path
    openresty_partial = "\n".join(
        line for line in SAMPLE_OPENRESTY_METRICS.splitlines()
        if "crowdsec" not in line and "ratelimit_bans" not in line
    )
    srv_or, url_or = _start_mock_metrics_server(openresty_partial)
    srv_mp, url_mp = _start_mock_metrics_server(SAMPLE_MAILPROXY_METRICS)

    rrd_calls: list[list[str]] = []

    def fake_subprocess_run(cmd, **_kwargs):
        rrd_calls.append(cmd)
        subcmd = cmd[1]
        if subcmd == "create":
            Path(cmd[2]).write_bytes(b"RRD_MOCK")
        elif subcmd == "graph":
            Path(cmd[2]).write_text("<svg>mock</svg>\n", encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    try:
        last_rendered: dict[str, float] = {}
        with mock.patch("metrics_rrd.rrd.subprocess.run", side_effect=fake_subprocess_run):
            status = run_cycle(
                data_dir=tmp_path,
                openresty_url=url_or,
                mailproxy_url=url_mp,
                img_format="svg",
                step=60,
                timeout=3.0,
                insecure=True,
                ca_cert=None,
                sni_host=None,
                rrdtool_bin="rrdtool",
                last_rendered=last_rendered,
                force_all_timeframes=True,
            )

            assert status["openresty"]["ok"] is True
            assert status["mailproxy"]["ok"] is True

            # Verify manifest.json
            manifest = json.loads((tmp_path / "graphs" / "manifest.json").read_text(encoding="utf-8"))
            assert manifest["format"] == "svg"
            assert len(manifest["graphs"]) == len(GRAPH_SPECS)
            assert all(g.get("help") for g in manifest["graphs"])
            assert manifest["summary"]["imap_active"] == 18
            assert manifest["summary"]["backends_up"] == 2
            assert manifest["summary"]["backends_total"] == 3
            assert len(manifest["summary"]["mail_backends"]) == 3

            # Verify all timeframes x all graphs exist
            for tf in TIMEFRAMES:
                for spec in GRAPH_SPECS:
                    svg = tmp_path / "graphs" / tf / f"{spec.id}.svg"
                    assert svg.exists(), f"Missing {svg}"

            # openresty_security had no events -> placeholder SVG written directly
            placeholder = (tmp_path / "graphs" / "1h" / "openresty_security.svg").read_text(encoding="utf-8")
            assert "No events recorded yet" in placeholder

            # Second immediate cycle should only re-render 1h & 24h (7d/30d/1y staggered)
            rrd_calls.clear()
            run_cycle(
                data_dir=tmp_path,
                openresty_url=url_or,
                mailproxy_url=url_mp,
                img_format="svg",
                step=60,
                timeout=3.0,
                insecure=True,
                ca_cert=None,
                sni_host=None,
                rrdtool_bin="rrdtool",
                last_rendered=last_rendered,
                force_all_timeframes=False,
            )
            graph_cmds = [c for c in rrd_calls if c[1] == "graph"]
            # 12 non-empty graphs x 2 due timeframes (1h, 24h) = 24
            assert len(graph_cmds) == 24
    finally:
        srv_or.shutdown()
        srv_mp.shutdown()


def test_openresty_dashboard_config_and_html():
    conf = (REPO_ROOT / "openresty" / "conf.d" / "webmail.conf").read_text(encoding="utf-8")
    assert "listen 127.0.0.1:9102;" in conf, "Missing loopback 9102 listener in webmail.conf"
    assert "metrics_dashboard.html" in conf, "Missing metrics_dashboard.html route in webmail.conf"
    assert "/var/lib/msxproxy-metrics/graphs/" in conf, "Missing graphs alias in webmail.conf"
    for needle in ("location = /status", "location = /metrics", "location = /metrics/mailproxy", "allow 127.0.0.1;", "deny all;"):
        assert needle in conf, f"Missing {needle!r} in webmail.conf"

    html_path = REPO_ROOT / "openresty" / "html" / "metrics_dashboard.html"
    assert html_path.exists()
    html_text = html_path.read_text(encoding="utf-8")
    assert "graphs/manifest.json" in html_text
    assert not re.search(r"https?://", html_text), "Dashboard HTML should not depend on external URLs/CDNs"

    http_conf = (REPO_ROOT / "deploy" / "openresty" / "msxproxy-http.conf").read_text(encoding="utf-8")
    assert "limit_req_zone" in http_conf
    assert "rate=10r/s" in http_conf
    assert "limit_req_dry_run" in http_conf
    assert "msxproxy_nginx_ratelimit_total" in http_conf
