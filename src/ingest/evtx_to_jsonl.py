"""Convert a Sysmon .evtx export into JSONL (one event per line), the input format of the pipeline.

Usage (from the project root, inside .venv):
    python -m src.ingest.evtx_to_jsonl data/raw/s6.evtx data/raw/s6.jsonl
"""
import argparse
import json


def convert(src: str, dst: str) -> int:
    from evtx import PyEvtxParser  # pip install evtx

    parser = PyEvtxParser(src)
    count = 0
    with open(dst, "w", encoding="utf-8") as out:
        for record in parser.records_json():
            out.write(json.dumps(json.loads(record["data"]), ensure_ascii=False) + "\n")
            count += 1
    return count


def main() -> None:
    ap = argparse.ArgumentParser(description="Convert a Sysmon .evtx file to JSONL")
    ap.add_argument("src", help="input .evtx file")
    ap.add_argument("dst", help="output .jsonl file")
    args = ap.parse_args()
    print(f"Converted {convert(args.src, args.dst)} events -> {args.dst}")


if __name__ == "__main__":
    main()
