"""Zero-dependency Prometheus text exposition format (0.0.4) scraper and parser."""
from __future__ import annotations

from dataclasses import dataclass
import math
import re
import ssl
import urllib.parse
import urllib.request

_TYPE_RE = re.compile(r"^#\s*TYPE\s+([a-zA-Z_:][a-zA-Z0-9_:]*)\s+(\S+)")
_SAMPLE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([^\s]+)(?:\s+\S+)?$"
)
_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


@dataclass(frozen=True)
class Sample:
    name: str
    labels: dict[str, str]
    value: float
    metric_type: str  # "counter" or "gauge"


def _unescape_label_value(raw: str) -> str:
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == '"':
                out.append('"')
            elif nxt == "\\":
                out.append("\\")
            else:
                out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_prometheus(text: str) -> list[Sample]:
    """Parse Prometheus text exposition format into a list of Samples."""
    declared_types: dict[str, str] = {}
    samples: list[Sample] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("#"):
            m_type = _TYPE_RE.match(line)
            if m_type:
                m_name, m_t = m_type.group(1), m_type.group(2).lower()
                declared_types[m_name] = "counter" if m_t == "counter" else "gauge"
            continue

        m = _SAMPLE_RE.match(line)
        if not m:
            continue

        name = m.group(1)
        labels_raw = m.group(2)
        val_raw = m.group(3)

        try:
            value = float(val_raw)
        except ValueError:
            continue
        if not math.isfinite(value):
            continue

        labels: dict[str, str] = {}
        if labels_raw:
            for lm in _LABEL_RE.finditer(labels_raw):
                labels[lm.group(1)] = _unescape_label_value(lm.group(2))

        metric_type = declared_types.get(name)
        if metric_type is None:
            metric_type = "counter" if name.endswith("_total") else "gauge"

        samples.append(Sample(name=name, labels=labels, value=value, metric_type=metric_type))

    return samples


def is_loopback_url(url: str) -> bool:
    host = (urllib.parse.urlparse(url).hostname or "").lower()
    return host in ("127.0.0.1", "localhost", "::1")


def scrape_url(
    url: str,
    timeout: float = 5.0,
    insecure: bool | None = None,
    ca_cert: str | None = None,
    sni_host: str | None = None,
) -> list[Sample]:
    """Fetch and parse a Prometheus /metrics endpoint."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported metrics URL scheme: {parsed.scheme!r}")

    headers = {"User-Agent": "msxproxy-metrics-rrd/1.0"}
    if sni_host:
        headers["Host"] = sni_host

    req = urllib.request.Request(url, headers=headers)

    ctx: ssl.SSLContext | None = None
    if parsed.scheme == "https":
        use_insecure = is_loopback_url(url) if insecure is None else insecure
        if use_insecure and not ca_cert:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx = ssl.create_default_context(cafile=ca_cert)

    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        charset = resp.headers.get_content_charset() or "utf-8"
        body = resp.read().decode(charset, errors="replace")

    return parse_prometheus(body)
