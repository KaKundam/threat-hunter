r"""ONE command from a Sysmon log to a hunting report.

    python -m src.hunt.auto --log data\raw\x.evtx
    python -m src.hunt.auto --log data\raw\x.jsonl --dry-run      # list seeds only, no AI calls

Steps: (1) load the log into Neo4j -> (2) find suspicious seeds automatically -> (3) the AI assesses
each seed and generates Sigma rules (single-event and correlation) when malicious/suspicious ->
(4) write the report to data/runs/<timestamp>/report.md.

Prerequisites: Neo4j running (docker compose up -d) and a .env file (NEO4J_*, GEMINI_API_KEY).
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
        return f"#{r.rank} {r.seed.name}  ERROR: {r.error[:90]}"
    a = r.assessment
    techniques = ", ".join(t.id for t in a.techniques) or "-"
    head = f"#{r.rank} {r.seed.name}  {a.verdict.upper()} ({a.confidence})  {techniques}"
    chains = len(r.chains.rules) if r.chains else 0
    if r.sigma is not None and not r.sigma.rules and not chains:
        return head + "  -> NO rule generated (see report.md for the reasons)"
    rules = len(r.sigma.rules) if r.sigma else 0
    return f"{head}  -> {rules} single-event rule(s), {chains} correlation rule(s)"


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
    return (f"Cannot connect to Neo4j or loading failed: {type(exc).__name__}: {exc}\n"
            "Check: (1) Docker Desktop is running; (2) `docker compose ps` shows neo4j as running; "
            "(3) NEO4J_PASSWORD in .env matches the Neo4j password.")


def main() -> int:
    from dotenv import load_dotenv

    ap = argparse.ArgumentParser(description="From a Sysmon log to a hunting report in one command")
    ap.add_argument("--log", required=True, help="Sysmon .evtx or .jsonl file")
    ap.add_argument("--dry-run", action="store_true", help="load the log and list seeds only, NO AI calls")
    ap.add_argument("--skip-ingest", action="store_true", help="use the already loaded graph, skip step 1")
    ap.add_argument("--wipe", action="store_true", help="DELETE the whole existing graph before loading")
    ap.add_argument("--keep-noise", action="store_true", help="do not drop known registry noise")
    ap.add_argument("--min-score", type=int, default=4, help="minimum seed score (default 4)")
    ap.add_argument("--max-seeds", type=int, default=10, help="maximum number of seeds to assess (default 10)")
    ap.add_argument("--no-sigma", action="store_true", help="do not generate single-event Sigma rules")
    ap.add_argument("--no-chains", action="store_true", help="do not generate correlation rules")
    ap.add_argument("--lang", default="English", help="language of the AI narrative fields")
    ap.add_argument("--out", default="data/runs", help="root directory for run outputs")
    ap.add_argument("--model", default=None)
    ap.add_argument("--timeout", type=int, default=None)
    args = ap.parse_args()

    load_dotenv()
    if not args.skip_ingest and not os.path.exists(args.log):
        print(f"Log file not found: {args.log}")
        return 2
    missing = missing_env(list(NEO4J_ENV) + ([] if args.dry_run else list(GEMINI_ENV)))
    if missing:
        print("Missing settings in .env: " + ", ".join(missing))
        return 2

    from src.graph.ingest import ingest_log
    from src.graph.loader import GraphLoader
    from src.hunt.seeds import find_seeds
    from src.hunt.trace import Tracer

    uri, user, password = (os.environ[k] for k in NEO4J_ENV)

    # ---- 1. ingest
    events_loaded: Optional[int] = None
    if args.skip_ingest:
        print("[1/4] Ingestion skipped (using the existing graph).")
    else:
        print("[1/4] Loading the log into the Neo4j graph...")
        loader = GraphLoader(uri, user, password)
        try:
            ingest = ingest_log(args.log, loader, drop_noise=not args.keep_noise, wipe=args.wipe)
        except (RuntimeError, ValueError, FileNotFoundError) as exc:
            print(f"Error: {exc}")
            return 2
        except Exception as exc:  # noqa: BLE001 - Neo4j connection/authentication error
            print(_neo4j_hint(exc))
            return 2
        finally:
            loader.close()
        events_loaded = ingest.loaded
        print(f"      {ingest.read} lines read, {ingest.loaded} events loaded, {ingest.dropped_noise} dropped as noise, "
              f"{ingest.errors} parse errors ({ingest.seconds:.1f}s)")

    # ---- 2. seeds
    print("[2/4] Searching the graph for suspicious seeds...")
    tracer = Tracer(uri, user, password)
    try:
        try:
            seeds = find_seeds(tracer, args.min_score, args.max_seeds)
        except Exception as exc:  # noqa: BLE001
            print(_neo4j_hint(exc))
            return 2

        if not seeds:
            print(f"      No seed reached {args.min_score} points: nothing to assess.")
            return 0
        print(f"      Found {len(seeds)} suspicious chain(s):")
        for rank, seed in enumerate(seeds, 1):
            kinds = ", ".join(sorted(seed.kinds))
            print(f"      #{rank}  score {seed.score:>2}  {seed.name}  [{kinds}]")

        if args.dry_run:
            per_seed = 1 + (0 if args.no_sigma else 1) + (0 if args.no_chains else 1)
            calls = len(seeds) * per_seed
            extra = (0 if args.no_sigma else 1) + (0 if args.no_chains else 1)
            print(f"\n[dry-run] A real run would call the AI at most {calls} times ({len(seeds)} assessment(s)"
                  f"{'' if not extra else f', plus {extra} rule-generation call(s) per malicious/suspicious seed'}).")
            print("          Observed in practice: 1,600-7,500 input tokens per assessment.")
            return 0

        # ---- 3. assessment
        from src.agent.llm import LLMClient
        from src.hunt.pipeline import hunt
        from src.hunt.report import render_report

        run_dir = os.path.join(args.out, datetime.now().strftime("%Y%m%d_%H%M%S"))
        llm = LLMClient(model=args.model, timeout_seconds=args.timeout)
        print(f"[3/4] AI assessment ({llm.model}), outputs in {run_dir}")
        results = hunt(
            tracer, llm, seeds, language=args.lang, with_sigma=not args.no_sigma, with_chains=not args.no_chains,
            out_dir=run_dir,
            progress=lambda rank, total, seed: print(f"      [{rank}/{total}] {seed.name} ...", flush=True))
    finally:
        tracer.close()

    # ---- 4. report
    meta = {"log": args.log, "started": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "model": llm.model,
            "events": events_loaded, "tokens_in": llm.usage["input_tokens"],
            "tokens_out": llm.usage["output_tokens"]}
    report_path = os.path.join(run_dir, "report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(render_report(results, meta))
    with open(os.path.join(run_dir, "run.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "results": [result_to_dict(r) for r in results]}, f,
                  ensure_ascii=False, indent=2)

    print("[4/4] Done.\n")
    for result in sorted(results, key=lambda r: r.rank):
        print("  " + summary_line(result))
    print(f"\nReport: {report_path}")
    print(f"Tokens: {meta['tokens_in']} in / {meta['tokens_out']} out")
    return 0


if __name__ == "__main__":
    sys.exit(main())
