"""
Lightweight RRDtool metrics collector and static graph generator for msxproxy.

Scrapes Prometheus text metrics from OpenResty (/metrics) and mailproxy
(http://127.0.0.1:9101/metrics), stores time-series in fixed-size RRD files,
and atomically renders static SVG/PNG graphs + manifest.json for OpenResty.
"""

__all__ = ["__version__"]
__version__ = "1.0.0"
