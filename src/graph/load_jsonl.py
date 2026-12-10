"""Nạp file Sysmon jsonl vào Neo4j.

Chạy từ thư mục gốc dự án:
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
    ap = argparse.ArgumentParser(description="Nạp log Sysmon (jsonl) vào Neo4j")
    ap.add_argument("jsonl", help="đường dẫn file jsonl")
    ap.add_argument("--drop-noise", action="store_true", help="bỏ các sự kiện nhiễu đã biết")
    ap.add_argument("--wipe", action="store_true", help="XÓA TOÀN BỘ đồ thị trước khi nạp")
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

    print(f"Dòng đọc được      : {stats.read}")
    print(f"Đã phân tích       : {dict(sorted(stats.parsed.items()))}")
    print(f"Chưa hỗ trợ (ID)   : {dict(sorted(stats.unsupported.items()))}")
    print(f"Bị lọc nhiễu       : {dict(sorted(stats.dropped_noise.items()))}")
    print(f"Đã nạp vào Neo4j   : {dict(loaded)}  ({elapsed:.1f}s)")
    if stats.error_count:
        print(f"LỖI PHÂN TÍCH      : {stats.error_count} dòng, ví dụ:")
        for line_no, message in stats.errors[:5]:
            print(f"  dòng {line_no}: {message}")


if __name__ == "__main__":
    main()
