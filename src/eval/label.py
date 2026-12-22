r"""Find the ProcessGuids of attack processes, to fill in the ground-truth label files.

Example, after running a scheduled-task test in the VM and exporting the log:
    python -m src.eval.label --log data/raw/s3.jsonl --contains schtasks --contains /create

Prints the events containing ALL strings given with --contains (case-insensitive), plus a YAML
snippet ready to paste into attack_guids. Only process creation events (Event ID 1) by default.
This is an evaluation helper: the hunting pipeline never reads labels.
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
    ap = argparse.ArgumentParser(description="Find ProcessGuids of attack processes in a log")
    ap.add_argument("--log", required=True, help="Sysmon JSONL file")
    ap.add_argument("--contains", action="append", default=[], help="text that must appear (repeatable)")
    ap.add_argument("--event-id", type=int, default=1)
    ap.add_argument("--since", default=None, help="only events from this time on, e.g. '2026-11-24 10:00:00'")
    args = ap.parse_args()

    events = load_events(args.log)
    matches = find_events(events, args.contains, args.event_id, args.since)
    if not matches:
        print("No matching event. Try fewer --contains strings.")
        return
    print(f"{len(matches)} matching event(s) (out of {len(events)}):\n")
    for event in matches:
        cmd = event.fields.get("CommandLine", "")
        print(f"{event.time}  {event.guid}\n    {event.fields.get('Image', '?')}\n    {cmd[:160]}")
    print("\nPaste into attack_guids if these are the attack processes:")
    seen = set()
    for event in matches:
        if event.guid not in seen:
            seen.add(event.guid)
            print(f'      - "{event.guid}"   # {event.fields.get("Image", "?")}')


if __name__ == "__main__":
    main()
