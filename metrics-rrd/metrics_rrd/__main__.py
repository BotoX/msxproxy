"""CLI entrypoint for the msxproxy RRDtool metrics collector & graph renderer."""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path
import shutil
import signal
import sys
import time

from .graphs import (
    TIMEFRAMES,
    SeriesMeta,
    build_summary,
    render_all_graphs,
    write_manifest,
)
from .rrd import (
    DEFAULT_HEARTBEAT,
    DEFAULT_STEP,
    ds_type_for_metric,
    ensure_rrd,
    series_filename,
    series_key,
    update_rrd,
    write_atomic_text,
)
from .scraper import Sample, scrape_url

logger = logging.getLogger("metrics_rrd")


def load_series_index(index_path: Path) -> dict[str, SeriesMeta]:
    if not index_path.exists():
        return {}
    try:
        raw = json.loads(index_path.read_text(encoding="utf-8"))
        out: dict[str, SeriesMeta] = {}
        for key, item in raw.items():
            out[key] = SeriesMeta(
                key=key,
                name=item["name"],
                labels=dict(item.get("labels", {})),
                ds_type=item["ds_type"],
                rrd_file=item["rrd_file"],
            )
        return out
    except Exception as exc:
        logger.warning("Could not load series index %s: %s", index_path, exc)
        return {}


def save_series_index(index_path: Path, registry: dict[str, SeriesMeta]) -> None:
    serializable = {
        key: {
            "name": meta.name,
            "labels": meta.labels,
            "ds_type": meta.ds_type,
            "rrd_file": meta.rrd_file,
        }
        for key, meta in sorted(registry.items())
    }
    write_atomic_text(index_path, json.dumps(serializable, indent=2) + "\n")


def run_cycle(
    *,
    data_dir: Path,
    openresty_url: str | None,
    mailproxy_url: str | None,
    img_format: str,
    step: int,
    timeout: float,
    insecure: bool | None,
    ca_cert: str | None,
    sni_host: str | None,
    rrdtool_bin: str,
    last_rendered: dict[str, float],
    force_all_timeframes: bool = False,
) -> dict[str, dict[str, object]]:
    """Run one scrape -> RRD update -> graph render -> manifest cycle."""
    rrd_dir = data_dir / "rrd"
    graphs_dir = data_dir / "graphs"
    index_path = data_dir / "series_index.json"
    rrd_dir.mkdir(parents=True, exist_ok=True)
    graphs_dir.mkdir(parents=True, exist_ok=True)

    registry = load_series_index(index_path)
    registry_dirty = False

    targets: list[tuple[str, str]] = []
    if openresty_url:
        targets.append(("openresty", openresty_url))
    if mailproxy_url:
        targets.append(("mailproxy", mailproxy_url))

    all_samples: list[Sample] = []
    scrape_status: dict[str, dict[str, object]] = {}
    now_ts = int(time.time())

    for source_name, url in targets:
        try:
            samples = scrape_url(
                url,
                timeout=timeout,
                insecure=insecure,
                ca_cert=ca_cert,
                sni_host=sni_host if source_name == "openresty" else None,
            )
            all_samples.extend(samples)
            scrape_status[source_name] = {
                "ok": True,
                "samples": len(samples),
                "error": None,
            }
            logger.debug("Scraped %d samples from %s (%s)", len(samples), source_name, url)
        except Exception as exc:
            logger.warning("Failed to scrape %s (%s): %s", source_name, url, exc)
            scrape_status[source_name] = {
                "ok": False,
                "samples": 0,
                "error": str(exc),
            }

    heartbeat = max(DEFAULT_HEARTBEAT, step * 3)
    for sample in all_samples:
        key = series_key(sample.name, sample.labels)
        meta = registry.get(key)
        if meta is None:
            ds_type = ds_type_for_metric(sample.metric_type)
            meta = SeriesMeta(
                key=key,
                name=sample.name,
                labels=dict(sample.labels),
                ds_type=ds_type,
                rrd_file=series_filename(sample.name, sample.labels),
            )
            registry[key] = meta
            registry_dirty = True

        rrd_path = rrd_dir / meta.rrd_file
        try:
            ensure_rrd(
                rrd_path,
                ds_type=meta.ds_type,
                step=step,
                heartbeat=heartbeat,
                rrdtool_bin=rrdtool_bin,
            )
            update_rrd(
                rrd_path,
                timestamp=now_ts,
                value=sample.value,
                ds_type=meta.ds_type,
                rrdtool_bin=rrdtool_bin,
            )
        except Exception as exc:
            logger.warning("Failed updating RRD %s (%s): %s", meta.rrd_file, key, exc)

    if registry_dirty:
        save_series_index(index_path, registry)

    # Decide which timeframes are due for rendering
    now_mono = time.monotonic()
    due_timeframes: list[str] = []
    for tf_key, (_, _, min_interval) in TIMEFRAMES.items():
        prev = last_rendered.get(tf_key)
        if force_all_timeframes or prev is None or (now_mono - prev) >= min_interval:
            due_timeframes.append(tf_key)

    if due_timeframes:
        render_all_graphs(
            series_registry=registry,
            rrd_dir=rrd_dir,
            graphs_dir=graphs_dir,
            timeframes_to_render=due_timeframes,
            img_format=img_format,
            rrdtool_bin=rrdtool_bin,
        )
        for tf_key in due_timeframes:
            last_rendered[tf_key] = now_mono

    summary = build_summary(all_samples)
    write_manifest(
        graphs_dir=graphs_dir,
        scrape_status=scrape_status,
        summary=summary,
        img_format=img_format,
    )
    return scrape_status


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="metrics-rrd",
        description="Scrape msxproxy Prometheus metrics into RRDtool and render HTML dashboard graphs.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path("/var/lib/msxproxy-metrics"),
        help="Directory for rrd/ and graphs/ output (default: %(default)s)",
    )
    parser.add_argument(
        "--openresty-url",
        default="http://127.0.0.1:9102/metrics",
        help="OpenResty /metrics URL; pass empty string to disable (default: %(default)s)",
    )
    parser.add_argument(
        "--mailproxy-url",
        default="http://127.0.0.1:9101/metrics",
        help="mailproxy /metrics URL; pass empty string to disable (default: %(default)s)",
    )
    parser.add_argument(
        "--interval",
        type=int,
        default=DEFAULT_STEP,
        help="Scrape and RRD step interval in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="HTTP scrape timeout in seconds (default: %(default)s)",
    )
    parser.add_argument(
        "--format",
        choices=("svg", "png"),
        default="svg",
        help="Graph image format (default: %(default)s)",
    )
    parser.add_argument(
        "--insecure",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Skip TLS cert verification on HTTPS scrapes (default: auto-enabled for loopback URLs)",
    )
    parser.add_argument(
        "--ca-cert",
        default=None,
        help="Path to CA bundle for verifying HTTPS scrape targets",
    )
    parser.add_argument(
        "--sni-host",
        default=None,
        help="Optional Host header for OpenResty scrape requests",
    )
    parser.add_argument(
        "--rrdtool-bin",
        default="rrdtool",
        help="Path to rrdtool executable (default: %(default)s)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single scrape + render cycle and exit",
    )
    parser.add_argument(
        "--log",
        default="INFO",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        help="Log verbosity (default: %(default)s)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    if not shutil.which(args.rrdtool_bin):
        logger.error(
            "rrdtool binary %r not found in PATH. Install with: apt install rrdtool",
            args.rrdtool_bin,
        )
        return 1

    stop_requested = False

    def _handle_signal(signum: int, _frame: object) -> None:
        nonlocal stop_requested
        logger.info("Received signal %d, shutting down...", signum)
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    last_rendered: dict[str, float] = {}
    logger.info(
        "Starting metrics-rrd (data_dir=%s, interval=%ds, format=%s)",
        args.data_dir,
        args.interval,
        args.format,
    )

    first = True
    while not stop_requested:
        cycle_start = time.monotonic()
        try:
            run_cycle(
                data_dir=args.data_dir,
                openresty_url=args.openresty_url or None,
                mailproxy_url=args.mailproxy_url or None,
                img_format=args.format,
                step=args.interval,
                timeout=args.timeout,
                insecure=args.insecure,
                ca_cert=args.ca_cert,
                sni_host=args.sni_host,
                rrdtool_bin=args.rrdtool_bin,
                last_rendered=last_rendered,
                force_all_timeframes=first,
            )
            first = False
        except Exception:
            logger.exception("Unexpected error during metrics-rrd cycle")

        if args.once:
            break

        elapsed = time.monotonic() - cycle_start
        sleep_for = max(1.0, args.interval - elapsed)
        deadline = time.monotonic() + sleep_for
        while not stop_requested and time.monotonic() < deadline:
            time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))

    return 0


if __name__ == "__main__":
    sys.exit(main())
