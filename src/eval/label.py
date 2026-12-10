r"""Tìm ProcessGuid của các tiến trình thuộc cuộc tấn công, để điền vào file nhãn.

Ví dụ, sau khi chạy một bài thử tác vụ định kỳ trong VM và xuất log:
    python -m src.eval.label --log data/raw/s3.jsonl --contains schtasks --contains /create

In các sự kiện có chứa MỌI chuỗi trong --contains (không phân biệt hoa thường), kèm đoạn YAML
sẵn để dán vào attack_guids. Mặc định chỉ xét sự kiện tạo tiến trình (Event ID 1).
"""
import argparse
from typing import List, Optional

from src.eval.backtest import LogEvent, load_events


def find_events(events: List[LogEvent], contains: List[str], event_id: int = 1,
                since: Optional[str] = None) -> List[LogEvent]:
    needles = [c.lower() for c in contains]
    found = []
    for event in events:
        if event.event_id != event_id:
            continue
        if since and event.time < since:
            continue
        haystack = " ".join(event.fields.values()).lower()
        if all(n in haystack for n in needles):
            found.append(event)
    return found


def main() -> None:
    ap = argparse.ArgumentParser(description="Tìm ProcessGuid của tiến trình tấn công trong log")
    ap.add_argument("--log", required=True, help="file jsonl Sysmon")
    ap.add_argument("--contains", action="append", default=[], help="chuỗi phải xuất hiện (có thể lặp lại)")
    ap.add_argument("--event-id", type=int, default=1)
    ap.add_argument("--since", default=None, help="chỉ xét từ thời điểm này, ví dụ '2026-11-24 10:00:00'")
    args = ap.parse_args()

    events = load_events(args.log)
    matches = find_events(events, args.contains, args.event_id, args.since)
    if not matches:
        print("Không có sự kiện nào khớp. Thử bớt chuỗi trong --contains.")
        return
    print(f"{len(matches)} sự kiện khớp (trên {len(events)} sự kiện):\n")
    for event in matches:
        cmd = event.fields.get("CommandLine", "")
        print(f"{event.time}  {event.guid}\n    {event.fields.get('Image', '?')}\n    {cmd[:160]}")
    print("\nDán vào attack_guids nếu đúng là tiến trình tấn công:")
    seen = set()
    for event in matches:
        if event.guid not in seen:
            seen.add(event.guid)
            print(f'      - "{event.guid}"   # {event.fields.get("Image", "?")}')


if __name__ == "__main__":
    main()