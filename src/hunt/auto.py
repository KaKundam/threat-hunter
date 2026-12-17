r"""Lệnh MỘT BƯỚC: từ log Sysmon đến báo cáo thẩm định.

    python -m src.hunt.auto --log data\raw\x.evtx
    python -m src.hunt.auto --log data\raw\x.jsonl --dry-run      # chỉ liệt kê seed, chưa gọi AI

Các bước: (1) nạp log vào Neo4j -> (2) tự tìm seed đáng ngờ -> (3) AI thẩm định từng seed và sinh
luật Sigma (đơn và phối hợp) nếu độc hại -> (4) ghi báo cáo vào data/runs/<thời gian>/report.md.

Cần có sẵn: Neo4j đang chạy (docker compose up -d) và file .env (NEO4J_*, GEMINI_API_KEY).
"""
import argparse
import json
import os
import sys
from datetime import datetime
from typing import Dict, List, Optional

from src.hunt.pipeline import HuntResult

NEO4J_ENV = ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD")
GEMINI_ENV = ("GEMINI_API_KEY",)


def missing_env(names, env: Optional[Dict[str, str]] = None) -> List[str]:
    env = os.environ if env is None else env
    return [name for name in names if not (env.get(name) or "").strip()]


def summary_line(r: HuntResult) -> str:
    if r.error:
        return f"#{r.rank} {r.seed.name}  LỖI: {r.error[:90]}"
    a = r.assessment
    techniques = ", ".join(t.id for t in a.techniques) or "-"
    head = f"#{r.rank} {r.seed.name}  {a.verdict.upper()} ({a.confidence})  {techniques}"
    chains = len(r.chains.rules) if r.chains else 0
    if r.sigma is not None and not r.sigma.rules and not chains:
        return head + "  -> KHÔNG sinh được luật (xem lý do trong report.md)"
    rules = len(r.sigma.rules) if r.sigma else 0
    return f"{head}  -> {rules} luật đơn, {chains} luật phối hợp"


def result_to_dict(r: HuntResult) -> dict:
    return {
        "rank": r.rank, "stem": r.stem,
        "seed": {"key": r.seed.key, "name": r.seed.name, "score": r.seed.score,
                 "reasons": r.seed.reasons, "members": r.seed.members, "start_time": str(r.seed.start_time)},
        "error": r.error,
        "assessment": r.assessment.to_dict() if r.assessment else None,
        "sigma": None if r.sigma is None else {
            "skipped_reason": r.sigma.skipped_reason, "errors": r.sigma.errors,
            "rules": [{"yaml": x.yaml, "validated": x.validated, "warnings": x.warnings}
                      for x in r.sigma.rules]},
        "chains": None if r.chains is None else {
            "skipped_reason": r.chains.skipped_reason, "errors": r.chains.errors,
            "rules": [{"yaml": x.yaml, "validated": x.validated, "warnings": x.warnings}
                      for x in r.chains.rules]},
        "tokens": {"input": r.tokens_in, "output": r.tokens_out},
    }


def _neo4j_hint(exc: Exception) -> str:
    return (f"Không kết nối được Neo4j hoặc nạp dữ liệu thất bại: {type(exc).__name__}: {exc}\n"
            "Kiểm tra: (1) Docker Desktop đang chạy; (2) `docker compose ps` thấy neo4j ở trạng thái running; "
            "(3) NEO4J_PASSWORD trong .env khớp mật khẩu của Neo4j.")


def main() -> int:
    from dotenv import load_dotenv

    ap = argparse.ArgumentParser(description="Từ log Sysmon đến báo cáo thẩm định, một lệnh")
    ap.add_argument("--log", required=True, help="file .evtx hoặc .jsonl của Sysmon")
    ap.add_argument("--dry-run", action="store_true", help="chỉ nạp log và liệt kê seed, KHÔNG gọi AI")
    ap.add_argument("--skip-ingest", action="store_true", help="dùng đồ thị đã nạp sẵn, bỏ bước 1")
    ap.add_argument("--wipe", action="store_true", help="XÓA toàn bộ đồ thị cũ trước khi nạp")
    ap.add_argument("--keep-noise", action="store_true", help="không lọc nhiễu Registry đã biết")
    ap.add_argument("--min-score", type=int, default=4, help="điểm tối thiểu của seed (mặc định 4)")
    ap.add_argument("--max-seeds", type=int, default=10, help="số seed tối đa được thẩm định (mặc định 10)")
    ap.add_argument("--no-sigma", action="store_true", help="không sinh luật Sigma đơn")
    ap.add_argument("--no-chains", action="store_true", help="không sinh luật phối hợp")
    ap.add_argument("--lang", default="Vietnamese")
    ap.add_argument("--out", default="data/runs", help="thư mục gốc lưu kết quả mỗi lần chạy")
    ap.add_argument("--model", default=None)
    ap.add_argument("--timeout", type=int, default=None)
    args = ap.parse_args()

    load_dotenv()
    if not args.skip_ingest and not os.path.exists(args.log):
        print(f"Không thấy file log: {args.log}")
        return 2
    missing = missing_env(list(NEO4J_ENV) + ([] if args.dry_run else list(GEMINI_ENV)))
    if missing:
        print("Thiếu cấu hình trong file .env: " + ", ".join(missing))
        return 2

    from src.graph.ingest import ingest_log
    from src.graph.loader import GraphLoader
    from src.hunt.seeds import find_seeds
    from src.hunt.trace import Tracer

    uri, user, password = (os.environ[k] for k in NEO4J_ENV)

    # ---- 1. nạp log
    events_loaded: Optional[int] = None
    if args.skip_ingest:
        print("[1/4] Bỏ qua bước nạp log (dùng đồ thị có sẵn).")
    else:
        print("[1/4] Nạp log vào đồ thị Neo4j...")
        loader = GraphLoader(uri, user, password)
        try:
            ingest = ingest_log(args.log, loader, drop_noise=not args.keep_noise, wipe=args.wipe)
        except (RuntimeError, ValueError, FileNotFoundError) as exc:
            print(f"Lỗi: {exc}")
            return 2
        except Exception as exc:  # noqa: BLE001 - lỗi kết nối/xác thực của Neo4j
            print(_neo4j_hint(exc))
            return 2
        finally:
            loader.close()
        events_loaded = ingest.loaded
        print(f"      {ingest.read} dòng đọc, {ingest.loaded} sự kiện đã nạp, {ingest.dropped_noise} bị lọc nhiễu, "
              f"{ingest.errors} lỗi phân tích ({ingest.seconds:.1f}s)")

    # ---- 2. tìm seed
    print("[2/4] Tự tìm seed đáng ngờ trên đồ thị...")
    tracer = Tracer(uri, user, password)
    try:
        try:
            seeds = find_seeds(tracer, args.min_score, args.max_seeds)
        except Exception as exc:  # noqa: BLE001
            print(_neo4j_hint(exc))
            return 2

        if not seeds:
            print(f"      Không có seed nào đạt {args.min_score} điểm: không có gì để thẩm định.")
            return 0
        print(f"      Tìm thấy {len(seeds)} chuỗi đáng ngờ:")
        for rank, seed in enumerate(seeds, 1):
            kinds = ", ".join(sorted(seed.kinds))
            print(f"      #{rank}  điểm {seed.score:>2}  {seed.name}  [{kinds}]")

        if args.dry_run:
            per_seed = 1 + (0 if args.no_sigma else 1) + (0 if args.no_chains else 1)
            calls = len(seeds) * per_seed
            extra = (0 if args.no_sigma else 1) + (0 if args.no_chains else 1)
            print(f"\n[dry-run] Chạy thật sẽ gọi AI tối đa {calls} lần ({len(seeds)} lần thẩm định"
                  f"{'' if not extra else f', cộng {extra} lần sinh luật cho mỗi seed bị kết luận độc hại/đáng ngờ'}).")
            print("          Ước lượng từ các lần chạy thực tế: 1.600-7.500 token vào mỗi lần thẩm định.")
            return 0

        # ---- 3. thẩm định
        from src.agent.llm import LLMClient
        from src.hunt.pipeline import hunt
        from src.hunt.report import render_report

        run_dir = os.path.join(args.out, datetime.now().strftime("%Y%m%d_%H%M%S"))
        llm = LLMClient(model=args.model, timeout_seconds=args.timeout)
        print(f"[3/4] AI thẩm định ({llm.model}), kết quả lưu ở {run_dir}")
        results = hunt(
            tracer, llm, seeds, language=args.lang, with_sigma=not args.no_sigma, with_chains=not args.no_chains,
            out_dir=run_dir,
            progress=lambda rank, total, seed: print(f"      [{rank}/{total}] {seed.name} ...", flush=True))
    finally:
        tracer.close()

    # ---- 4. báo cáo
    meta = {"log": args.log, "started": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "model": llm.model,
            "events": events_loaded, "tokens_in": llm.usage["input_tokens"],
            "tokens_out": llm.usage["output_tokens"]}
    report_path = os.path.join(run_dir, "report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(render_report(results, meta))
    with open(os.path.join(run_dir, "run.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "results": [result_to_dict(r) for r in results]}, f,
                  ensure_ascii=False, indent=2)

    print("[4/4] Xong.\n")
    for result in sorted(results, key=lambda r: r.rank):
        print("  " + summary_line(result))
    print(f"\nBáo cáo: {report_path}")
    print(f"Token: {meta['tokens_in']} vào / {meta['tokens_out']} ra")
    return 0


if __name__ == "__main__":
    sys.exit(main())