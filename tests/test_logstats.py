from src.eval.backtest import LogEvent
from src.eval.logstats import estimate_table, hours_to_reach, summarize


def ev(time, eid=1):
    return LogEvent(event_id=eid, host="H", time=time, guid="{g}", fields={})


def test_summary_separates_wallclock_from_active_hours():
    # 2 active hours (09h: 4 events, 11h: 2 events); the machine is idle at 10h
    events = ([ev(f"2026-11-23 09:{m:02d}:00.000") for m in (0, 10, 20)] + [ev("2026-11-23 09:59:59.000", 3)]
              + [ev("2026-11-23 11:00:00.000"), ev("2026-11-23 11:30:00.000", 13)])
    s = summarize(events)
    assert s["total"] == 6 and s["active_hours"] == 2
    assert abs(s["span_hours"] - 2.5) < 1e-6
    assert abs(s["per_wallclock_hour"] - 6 / 2.5) < 1e-6
    assert s["per_active_hour"] == 3 and s["median_per_active_hour"] == 3 and s["busiest_hour"] == 4
    assert s["by_event_id"] == {1: 4, 3: 1, 13: 1}


def test_handles_iso_timestamps_and_empty_logs():
    s = summarize([ev("2026-11-23T08:45:26.0308956Z"), ev("2026-11-23T08:50:00Z")])
    assert s["active_hours"] == 1 and s["total"] == 2
    empty = summarize([])
    assert empty["total"] == 0 and empty["per_active_hour"] is None


def test_estimates_scale_linearly():
    table = estimate_table(100, hours_per_day=8, days_per_week=5)
    assert table["1 hour"] == 100 and table["1 day (8 h)"] == 800
    assert table["1 week (5 days)"] == 4000 and table["1 month (22 days)"] == 17600
    assert hours_to_reach(10000, 200) == 50
