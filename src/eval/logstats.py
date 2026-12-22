r"""Log volume statistics, to convert "number of events" into "machine usage time".

    python -m src.eval.logstats --log data/raw/sysmon_test.jsonl

The wall-clock span between the first and last event is usually longer than the time the machine
was actually used (a VM may be suspended or idle). Both rates are reported:
  - per wall-clock hour : total events / (last - first)
  - per ACTIVE hour     : total events / number of hours with at least one event (closer to usage)
"""
import argparse
import statistics
from collections import Counter
from datetime import datetime
from typing import Any, Dict, List, Optional

from src.eval.backtest import LogEvent, load_events


def parse_time(value: str) -> Optional[datetime]:
    text = value.replace("T", " ").rstrip("Z")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(text[:26] if "." in text else text, fmt)
        except ValueError:
            continue
    return None


def summarize(events: List[LogEvent]) -> Dict[str, Any]:
    times = [(e, parse_time(e.time)) for e in events]
    parsed = [t for _, t in times if t is not None]
    result: Dict[str, Any] = {"total": len(events), "by_event_id": Counter(e.event_id for e in events)}
    if not parsed:
        return {**result, "first": None, "last": None, "span_hours": 0.0, "active_hours": 0,
                "per_wallclock_hour": None, "per_active_hour": None, "median_per_active_hour": None,
                "busiest_hour": None}

    hours = Counter(t.strftime("%Y-%m-%d %H") for t in parsed)
    span = (max(parsed) - min(parsed)).total_seconds() / 3600
    result.update({
        "first": min(parsed), "last": max(parsed), "span_hours": span,
        "active_hours": len(hours),
        "per_wallclock_hour": len(parsed) / span if span > 0 else None,
        "per_active_hour": len(parsed) / len(hours),
        "median_per_active_hour": statistics.median(hours.values()),
        "busiest_hour": max(hours.values()),
    })
    return result


def estimate_table(rate_per_hour: float, hours_per_day: int = 8, days_per_week: int = 5) -> Dict[str, int]:
    """Expected number of events per usage period at a constant `rate_per_hour`."""
    day = rate_per_hour * hours_per_day
    return {"1 hour": round(rate_per_hour), f"1 day ({hours_per_day} h)": round(day),
            f"1 week ({days_per_week} days)": round(day * days_per_week),
            "1 month (22 days)": round(day * 22)}


def hours_to_reach(target_events: int, rate_per_hour: float) -> float:
    return target_events / rate_per_hour


def main() -> None:
    ap = argparse.ArgumentParser(description="Sysmon log volume statistics")
    ap.add_argument("--log", required=True)
    args = ap.parse_args()

    events = load_events(args.log)
    s = summarize(events)
    print(f"Total events           : {s['total']}")
    if not s["first"]:
        print("No event timestamp could be parsed.")
        return
    print(f"From {s['first']} to {s['last']} (UTC): {s['span_hours']:.1f} wall-clock hours, "
          f"{s['active_hours']} active hours")
    wall = s["per_wallclock_hour"]
    print(f"Rate per wall-clock hour: {'n/a' if wall is None else f'{wall:.0f}'} events/h")
    print(f"Rate per active hour    : {s['per_active_hour']:.0f} events/h "
          f"(median {s['median_per_active_hour']:.0f}, busiest hour {s['busiest_hour']})")
    print("By Event ID             : " + ", ".join(f"{k}:{v}" for k, v in sorted(s["by_event_id"].items())))
    print("\nProjection at the active-hour rate:")
    for label, count in estimate_table(s["per_active_hour"]).items():
        print(f"  {label:<20} ~ {count} events")


if __name__ == "__main__":
    main()
