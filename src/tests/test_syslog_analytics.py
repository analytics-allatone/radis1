"""v9.38.0 Log Analytics - unit tests for the pure helpers and route wiring (no database needed).

    cd src && python -m pytest tests/test_syslog_analytics.py -q
"""
import api.v1.syslog_api as S


def test_analytics_routes_registered():
    paths = {r.path for r in S.syslog_router.routes}
    for p in ("/syslog/analytics/fields", "/syslog/analytics/explore", "/syslog/analytics/timeseries",
              "/syslog/analytics/breakdowns", "/syslog/analytics/anomalies", "/syslog/analytics/export"):
        assert p in paths, f"missing route {p}"


def test_groupable_is_a_safe_whitelist():
    # the explorer must only ever group by a known column (no user string reaches SQL)
    for key in ("action", "event_type", "vendor", "protocol", "severity", "src_ip", "dst_ip", "src_port",
                "dst_port", "device_name", "rule", "app"):
        assert key in S._GROUPABLE
    # keys are plain identifiers
    assert all(k.replace("_", "").isalnum() for k in S._GROUPABLE)


def test_bucket_for_window():
    assert S._bucket_for(1) == "minute"
    assert S._bucket_for(2) == "minute"
    assert S._bucket_for(24) == "hour"
    assert S._bucket_for(24 * 7) == "hour"
    assert S._bucket_for(24 * 30) == "day"


def test_pct_change():
    assert S._pct_change(150, 100) == 50.0
    assert S._pct_change(50, 100) == -50.0
    assert S._pct_change(100, 100) == 0.0
    assert S._pct_change(5, 0) is None       # no baseline -> undefined
    assert S._pct_change(0, 0) is None


def test_spikes_flags_outlier_in_realistic_window():
    series = [(f"h{i:02d}", 10) for i in range(23)] + [("spike", 300)]
    sp = S._spikes(series)
    assert sp and sp[0]["bucket"] == "spike"
    assert sp[0]["z"] > 3


def test_spikes_quiet_and_tiny_series():
    assert S._spikes([(f"h{i:02d}", 10) for i in range(24)]) == []   # flat -> nothing
    assert S._spikes([("a", 5), ("b", 500)]) == []                    # too few buckets -> nothing
    assert S._spikes([]) == []


def test_measure_builds_expression():
    # count and bytes both return a SQLAlchemy expression without raising
    assert S._measure("count") is not None
    assert S._measure("bytes") is not None
