# msxproxy metrics-rrd

Lightweight, zero-Python-dependency RRDtool metrics collector and static graph generator for `msxproxy`.

## How it works

1. Periodically scrapes Prometheus text metrics from:
   - OpenResty: `http://127.0.0.1:9102/metrics`
   - mailproxy: `http://127.0.0.1:9101/metrics`
2. Stores each metric series in its own fixed-size `.rrd` file under `/var/lib/msxproxy-metrics/rrd/` using restart-safe `DERIVE` (min=0) for counters and `GAUGE` for gauges.
   - Retention: 1m for 2d, 5m for 14d, 30m for 60d, 2h for 400d (~25 KB per series).
3. Atomically renders 11 SVG (or PNG) graphs across `1h`, `24h`, `7d`, `30d`, and `1y` into `/var/lib/msxproxy-metrics/graphs/` along with `manifest.json`.
4. OpenResty serves the static HTML dashboard at `/metrics/dashboard/` and the pre-rendered graphs at `/metrics/dashboard/graphs/` using the same internal IP allowlist as `/metrics` and `/status`.

## Requirements

- Python 3.10+ (standard library only)
- `rrdtool` (`apt install rrdtool`)

## Manual Usage

```bash
# Single scrape & render cycle
python3 -m metrics_rrd --data-dir /var/lib/msxproxy-metrics --once

# Daemon mode (60s interval, SVG output)
python3 -m metrics_rrd --data-dir /var/lib/msxproxy-metrics --interval 60 --format svg
```
