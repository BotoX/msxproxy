"""RRDtool CLI wrapper with atomic graph writes and restart-safe DERIVE storage."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import subprocess

_SAFE_RE = re.compile(r"[^a-zA-Z0-9._-]+")

# 60s step, 180s heartbeat (tolerates brief scrape hiccups).
# Covers 1h & 24h at 1m, 7d at 5m, 30d at 30m, 1y at 2h (~25 KB per series).
DEFAULT_STEP = 60
DEFAULT_HEARTBEAT = 180
DEFAULT_RRAS = (
    "RRA:AVERAGE:0.5:1:2880",    # 1m resolution for 2 days
    "RRA:MAX:0.5:1:2880",
    "RRA:AVERAGE:0.5:5:4032",    # 5m resolution for 14 days
    "RRA:MAX:0.5:5:4032",
    "RRA:AVERAGE:0.5:30:2880",   # 30m resolution for 60 days
    "RRA:MAX:0.5:30:2880",
    "RRA:AVERAGE:0.5:120:4800",  # 2h resolution for 400 days
    "RRA:MAX:0.5:120:4800",
)


def series_key(name: str, labels: dict[str, str]) -> str:
    """Canonical Prometheus-style key for a metric series."""
    if not labels:
        return name
    parts = [f'{k}="{labels[k]}"' for k in sorted(labels)]
    return f"{name}{{{','.join(parts)}}}"


def series_filename(name: str, labels: dict[str, str]) -> str:
    """Deterministic, path-safe, collision-resistant .rrd filename for a series."""
    canon = series_key(name, labels)
    parts = [_SAFE_RE.sub("_", name).replace("..", "_").strip("._")]
    for k in sorted(labels):
        parts.append(_SAFE_RE.sub("_", f"{k}_{labels[k]}").replace("..", "_").strip("._"))
    stem = "__".join(p for p in parts if p)
    digest = hashlib.sha1(canon.encode("utf-8")).hexdigest()[:8]
    if len(stem) > 72:
        stem = stem[:72].rstrip("._")
    return f"{stem}_{digest}.rrd"


def ds_type_for_metric(metric_type: str) -> str:
    """Map Prometheus metric type to RRD DS type (DERIVE avoids counter-reset spikes)."""
    return "DERIVE" if metric_type == "counter" else "GAUGE"


def escape_rrd_text(text: str) -> str:
    """Escape colons for RRDtool COMMENT / LINE / GPRINT strings."""
    return text.replace("\\", "\\\\").replace(":", "\\:")


def escape_rrd_path(path: Path | str) -> str:
    """Escape colons in filesystem paths inside RRDtool DEF: specifications."""
    return str(path).replace("\\", "\\\\").replace(":", "\\:")


def ensure_rrd(
    rrd_path: Path,
    ds_type: str,
    step: int = DEFAULT_STEP,
    heartbeat: int = DEFAULT_HEARTBEAT,
    rrdtool_bin: str = "rrdtool",
) -> bool:
    """Create the RRD file if it does not already exist. Returns True if created."""
    if rrd_path.exists():
        return False
    rrd_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        rrdtool_bin,
        "create",
        str(rrd_path),
        "--step",
        str(step),
        "--start",
        "N-1",
        f"DS:v:{ds_type}:{heartbeat}:0:U",
        *DEFAULT_RRAS,
    ]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return True


def update_rrd(
    rrd_path: Path,
    timestamp: int,
    value: float,
    ds_type: str,
    rrdtool_bin: str = "rrdtool",
) -> None:
    """Insert a single sample into an existing RRD file."""
    if ds_type == "DERIVE":
        val_str = str(max(0, int(round(value))))
    else:
        if float(value).is_integer():
            val_str = str(int(value))
        else:
            val_str = f"{value:.6g}"

    cmd = [rrdtool_bin, "update", str(rrd_path), f"{timestamp}:{val_str}"]
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def render_graph(
    output_path: Path,
    graph_args: list[str],
    rrdtool_bin: str = "rrdtool",
) -> None:
    """Run `rrdtool graph` into a temp file and atomically replace `output_path`."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(f".{output_path.name}.tmp.{os.getpid()}")
    cmd = [rrdtool_bin, "graph", str(tmp_path), *graph_args]
    try:
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise


def write_atomic_text(output_path: Path, content: str) -> None:
    """Atomically write UTF-8 text (e.g. manifest.json or placeholder SVG)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(f".{output_path.name}.tmp.{os.getpid()}")
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, output_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
