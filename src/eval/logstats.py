r"""Thống kê tốc độ sinh log để quy đổi "số sự kiện" sang "thời gian dùng máy".

    python -m src.eval.logstats --log data/raw/sysmon_test.jsonl

Khoảng thời gian giữa sự kiện đầu và cuối (đồng hồ treo tường) thường dài hơn thời gian máy thực sự
được dùng, vì máy ảo có thể tắt hoặc để yên. Nên báo cáo cả hai cách:
  - theo giờ đồng hồ      : tổng sự kiện / (cuối - đầu)
  - theo giờ CÓ HOẠT ĐỘNG : tổng sự kiện / số giờ có ít nhất một sự kiện (sát với "giờ dùng máy" hơn)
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
    """Số sự kiện dự kiến theo thời gian dùng máy, nếu giữ nguyên tốc độ `rate_per_hour`."""
    day = rate_per_hour * hours_per_day
    return {"1 giờ": round(rate_per_hour), f"1 ngày ({hours_per_day} giờ)": round(day),
            f"1 tuần ({days_per_week} ngày)": round(day * days_per_week),
            "1 tháng (22 ngày)": round(day * 22)}


def hours_to_reach(target_events: int, rate_per_hour: float) -> float:
    return target_events / rate_per_hour


def main() -> None:
    ap = argparse.ArgumentParser(description="Thống kê tốc độ sinh log Sysmon")
    ap.add_argument("--log", required=True)
    args = ap.parse_args()

    events = load_events(args.log)
    s = summarize(events)
    print(f"Tổng số sự kiện        : {s['total']}")
    if not s["first"]:
        print("Không đọc được thời gian của sự kiện nào.")
        return
    print(f"Từ {s['first']} đến {s['last']} (UTC): {s['span_hours']:.1f} giờ đồng hồ, "
          f"{s['active_hours']} giờ có hoạt động")
    wall = s["per_wallclock_hour"]
    print(f"Tốc độ theo giờ đồng hồ : {'n/a' if wall is None else f'{wall:.0f}'} sự kiện/giờ")
    print(f"Tốc độ theo giờ hoạt động: {s['per_active_hour']:.0f} sự kiện/giờ "
          f"(trung vị {s['median_per_active_hour']:.0f}, giờ bận nhất {s['busiest_hour']})")
    print("Theo Event ID           : " + ", ".join(f"{k}:{v}" for k, v in sorted(s["by_event_id"].items())))
    print("\nQuy đổi theo tốc độ theo giờ hoạt động:")
    for label, count in estimate_table(s["per_active_hour"]).items():
        print(f"  {label:<20} ~ {count} sự kiện")


if __name__ == "__main__":
    main()