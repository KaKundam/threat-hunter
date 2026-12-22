"""Load a Sysmon JSONL file into Neo4j.

Run from the project root:
    python -m src.graph.load_jsonl data/raw/sysmon_test.jsonl
    python -m src.graph.load_jsonl data/raw/sysmon_test.jsonl --drop-noise --wipe
"""
import argparse
import os
import time

from dotenv import load_dotenv

from src.graph.loader import GraphLoader
from src.ingest.parser import ParseStats, iter_events


def main() -> None:
    ap = argparse.ArgumentParser(description="Load a Sysmon log (JSONL) into Neo4j")
    ap.add_argument("jsonl", help="path to the JSONL file")
    ap.add_argument("--drop-noise", action="store_true", help="drop known noise events")
    ap.add_argument("--wipe", action="store_true", help="DELETE THE WHOLE graph before loading")
    ap.add_argument("--batch-size", type=int, default=1000)
    args = ap.parse_args()

    load_dotenv()
    loader = GraphLoader(
        os.environ["NEO4J_URI"], os.environ["NEO4J_USER"], os.environ["NEO4J_PASSWORD"]
    )
    stats = ParseStats()
    try:
        loader.init_schema()
        if args.wipe:
            loader.wipe()
        start = time.time()
        loaded = loader.load(iter_events(args.jsonl, stats, args.drop_noise), args.batch_size)
        elapsed = time.time() - start
    finally:
        loader.close()

    print(f"Lines read         : {stats.read}")
    print(f"Parsed (by ID)     : {dict(sorted(stats.parsed.items()))}")
    print(f"Unsupported (ID)   : {dict(sorted(stats.unsupported.items()))}")
    print(f"Dropped as noise   : {dict(sorted(stats.dropped_noise.items()))}")
    print(f"Loaded into Neo4j  : {dict(loaded)}  ({elapsed:.1f}s)")
    if stats.error_count:
        print(f"PARSE ERRORS       : {stats.error_count} lines, e.g.:")
        for line_no, message in stats.errors[:5]:
            print(f"  line {line_no}: {message}")


if __name__ == "__main__":
    main()
