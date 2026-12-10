r"""Đánh giá hệ thống trên nhiều kịch bản tấn công và các log lành tính tách riêng.

Với mỗi kịch bản (một log Sysmon + danh sách ProcessGuid thuộc cuộc tấn công):
  1. Nạp log vào đồ thị sạch, tự tìm seed (src.hunt.seeds).
  2. "Seed recall": có seed nào mà chuỗi truy vết của nó chứa tiến trình tấn công không?
  3. AI thẩm định các seed (bỏ qua khi dùng --seeds-only):
       - kết luận đúng (malicious/suspicious) cho seed tấn công?
       - mã ATT&CK kỳ vọng có xuất hiện không (khớp đúng, hoặc khớp ở mức kỹ thuật cha)?
       - seed KHÔNG thuộc tấn công mà bị kết luận malicious/suspicious là "báo động giả".
  4. Luật Sigma sinh ra được backtest: trên chính log kịch bản (bắt được tiến trình tấn công
     không, có khớp nhầm không) và trên các log lành tính tách riêng (số lần khớp nhầm).

CẢNH BÁO: lệnh này XÓA đồ thị Neo4j hiện tại trước mỗi kịch bản (để các log không lẫn vào nhau),
nên bắt buộc phải thêm --yes-wipe.

Chạy từ thư mục gốc dự án, trong .venv:
    python -m src.eval.evaluate --seeds-only --yes-wipe      # miễn phí: chỉ đo khả năng tìm seed
    python -m src.eval.evaluate --yes-wipe                    # đầy đủ (gọi AI)
"""
import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

from src.eval.backtest import LogEvent, UnsupportedRule, compile_rule, evaluate_rule, load_events
from src.hunt.pipeline import HuntResult
from src.hunt.seeds import SeedCandidate

ALERT_VERDICTS = ("malicious", "suspicious")


# ------------------------------------------------------------ cấu trúc dữ liệu

@dataclass
class RuleScore:
    title: str
    seed_name: str
    category: str = "?"
    validated: bool = False
    supported: bool = True
    error: Optional[str] = None
    tp: int = 0                      # sự kiện tấn công được luật bắt (trên log kịch bản)
    positives: int = 0               # sự kiện tấn công thuộc loại log của luật
    fp_own: int = 0                  # khớp nhầm trên log kịch bản
    benign_fp: int = 0               # khớp trên các log lành tính (mọi lần khớp đều là FP)
    benign_events: int = 0           # số sự kiện lành tính được đánh giá


@dataclass
class ScenarioScore:
    id: str
    technique: str
    n_events: int
    n_seeds: int
    seed_found: bool
    attack_seed: Optional[str] = None
    attack_seed_rank: Optional[int] = None
    attack_verdict: Optional[str] = None
    verdict_ok: Optional[bool] = None
    technique_exact: Optional[bool] = None
    technique_parent: Optional[bool] = None
    benign_seeds: int = 0
    false_alarm_seeds: int = 0
    rules: List[RuleScore] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


# ------------------------------------------------------------ chấm điểm (logic thuần)

def guid_of(key: str) -> str:
    """'DESKTOP|{guid}' -> '{guid}' (chữ thường)."""
    return key.split("|", 1)[-1].lower()


def technique_match(expected: str, found_ids: List[str]) -> Tuple[bool, bool]:
    """(khớp đúng, khớp ở mức kỹ thuật cha). Ví dụ kỳ vọng T1053.005 mà tìm thấy T1053.002 -> (False, True)."""
    expected = expected.strip().upper()
    ids = [i.strip().upper() for i in found_ids]
    return expected in ids, any(i.split(".")[0] == expected.split(".")[0] for i in ids)


def _score_rule(rule_yaml: str, title_hint: str, seed_name: str, validated: bool, attack: Set[str],
                neutral: Set[str], scenario_events: List[LogEvent],
                benign_events: Dict[str, List[LogEvent]], scenario_id: str) -> RuleScore:
    score = RuleScore(title=title_hint, seed_name=seed_name, validated=validated)
    try:
        compiled = compile_rule(yaml.safe_load(rule_yaml), "eval")
    except (UnsupportedRule, re.error, yaml.YAMLError) as exc:
        score.supported, score.error = False, str(exc)
        return score
    score.title, score.category = compiled.title, compiled.category

    own = evaluate_rule(compiled, scenario_events, scenario_id, attack, neutral)
    score.tp, score.positives, score.fp_own = own.tp or 0, own.positives or 0, own.fp or 0
    for events in benign_events.values():
        report = evaluate_rule(compiled, events, scenario_id, set(), set())   # mọi lần khớp là FP
        score.benign_fp += len(report.matches)
        score.benign_events += report.evaluated
    return score


def score_scenario(scenario: dict, seeds: List[SeedCandidate], trace_guids: Dict[str, Set[str]],
                   results: List[HuntResult], scenario_events: List[LogEvent],
                   benign_events: Dict[str, List[LogEvent]], neutral_guids: Set[str]) -> ScenarioScore:
    """Chấm điểm một kịch bản từ các kết quả đã có (không gọi Neo4j hay AI)."""
    sid = scenario["id"]
    attack = {str(g).lower() for g in scenario.get("attack_guids") or []}
    by_key = {r.seed.key: r for r in results}

    kinds: Dict[str, str] = {}
    for seed in seeds:
        guids = trace_guids.get(seed.key) or {guid_of(seed.key)}
        kinds[seed.key] = "attack" if guids & attack else "neutral" if guids & neutral_guids else "benign"

    attack_seeds = [s for s in seeds if kinds[s.key] == "attack"]
    score = ScenarioScore(id=sid, technique=str(scenario.get("technique", "")), n_events=len(scenario_events),
                          n_seeds=len(seeds), seed_found=bool(attack_seeds))

    if attack_seeds:
        best = attack_seeds[0]                                  # seeds đã xếp theo điểm giảm dần
        score.attack_seed, score.attack_seed_rank = best.name, seeds.index(best) + 1
        result = by_key.get(best.key)
        if result and result.assessment:
            ids = [t.id for t in result.assessment.techniques]
            score.attack_verdict = result.assessment.verdict
            score.verdict_ok = result.assessment.verdict in ALERT_VERDICTS
            score.technique_exact, score.technique_parent = technique_match(score.technique, ids)
        elif result and result.error:
            score.errors.append(f"{best.name}: {result.error}")

    for seed in seeds:
        if kinds[seed.key] != "benign":
            continue
        score.benign_seeds += 1
        result = by_key.get(seed.key)
        if result and result.assessment and result.assessment.verdict in ALERT_VERDICTS:
            score.false_alarm_seeds += 1

    for result in results:
        if result.sigma:
            for rule in result.sigma.rules:
                score.rules.append(_score_rule(
                    rule.yaml, result.seed.name or "?", result.seed.name or "?", rule.validated, attack,
                    neutral_guids, scenario_events, benign_events, sid))
    return score


def _ratio(num: int, den: int) -> Optional[float]:
    return None if den == 0 else num / den


def aggregate(scores: List[ScenarioScore]) -> Dict[str, Any]:
    found = [s for s in scores if s.seed_found]
    judged = [s for s in found if s.attack_verdict is not None]
    rules = [r for s in scores for r in s.rules]
    supported = [r for r in rules if r.supported]
    attack_rules = [r for r in supported if r.positives > 0]
    benign_events = sum(r.benign_events for r in supported)
    benign_fp = sum(r.benign_fp for r in supported)
    return {
        "scenarios": len(scores),
        "seed_found": len(found),
        "seed_recall": _ratio(len(found), len(scores)),
        "judged": len(judged),
        "verdict_ok": sum(1 for s in judged if s.verdict_ok),
        "verdict_accuracy": _ratio(sum(1 for s in judged if s.verdict_ok), len(judged)),
        "technique_exact": sum(1 for s in judged if s.technique_exact),
        "technique_parent": sum(1 for s in judged if s.technique_parent),
        "benign_seeds": sum(s.benign_seeds for s in scores),
        "false_alarm_seeds": sum(s.false_alarm_seeds for s in scores),
        "false_alarm_rate": _ratio(sum(s.false_alarm_seeds for s in scores), sum(s.benign_seeds for s in scores)),
        "rules": len(rules),
        "rules_validated": sum(1 for r in rules if r.validated),
        "rules_supported": len(supported),
        "attack_rules": len(attack_rules),
        "attack_rules_with_tp": sum(1 for r in attack_rules if r.tp > 0),
        "rules_with_own_fp": sum(1 for r in supported if r.fp_own > 0),
        "benign_fp": benign_fp,
        "benign_events": benign_events,
        "benign_fp_per_1000": None if benign_events == 0 else benign_fp / benign_events * 1000,
        "rules_with_benign_fp": sum(1 for r in supported if r.benign_fp > 0),
    }


# ------------------------------------------------------------ báo cáo

def _pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def _yn(value: Optional[bool]) -> str:
    return "-" if value is None else ("có" if value else "không")


def render_markdown(scores: List[ScenarioScore], agg: Dict[str, Any], meta: Dict[str, Any]) -> str:
    lines = ["# Kết quả đánh giá", "",
             f"- Thời điểm: {meta.get('started', '?')} | mô hình: `{meta.get('model', '(không dùng AI)')}`",
             f"- Ngưỡng seed: {meta.get('min_score', '?')} điểm | log lành tính tách riêng: {meta.get('benign_logs', 0)} file", "",
             "## Theo kịch bản", "",
             "| Kịch bản | Kỹ thuật | Sự kiện | Seed | Tìm thấy seed tấn công | Kết luận | Đúng kết luận | ATT&CK đúng | ATT&CK (mức cha) | Báo động giả | Số luật |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in scores:
        found = f"có (hạng {s.attack_seed_rank}: {s.attack_seed})" if s.seed_found else "KHÔNG"
        lines.append(f"| {s.id} | {s.technique} | {s.n_events} | {s.n_seeds} | {found} | {s.attack_verdict or '-'} | "
                     f"{_yn(s.verdict_ok)} | {_yn(s.technique_exact)} | {_yn(s.technique_parent)} | "
                     f"{s.false_alarm_seeds}/{s.benign_seeds} | {len(s.rules)} |")
    lines += ["", "## Luật Sigma (backtest)", "",
              "| Kịch bản | Luật | Loại log | pySigma | TP/tiến trình tấn công | FP trên log kịch bản | FP trên log lành tính |",
              "|---|---|---|---|---|---|---|"]
    for s in scores:
        for r in s.rules:
            if not r.supported:
                lines.append(f"| {s.id} | {r.title[:60]} | - | - | không đánh giá được: {str(r.error)[:60]} | - | - |")
                continue
            lines.append(f"| {s.id} | {r.title[:60]} | {r.category} | {'hợp lệ' if r.validated else 'chưa kiểm tra'} | "
                         f"{r.tp}/{r.positives} | {r.fp_own} | {r.benign_fp}/{r.benign_events} |")
    benign_rate = "n/a" if agg["benign_fp_per_1000"] is None else f"{agg['benign_fp_per_1000']:.2f}"
    lines += ["", "## Tổng hợp", "",
              f"- Seed recall: **{agg['seed_found']}/{agg['scenarios']}** ({_pct(agg['seed_recall'])})",
              f"- Kết luận đúng (trên các kịch bản có seed và đã thẩm định): **{agg['verdict_ok']}/{agg['judged']}** ({_pct(agg['verdict_accuracy'])})",
              f"- ATT&CK khớp đúng: {agg['technique_exact']}/{agg['judged']} | khớp ở mức kỹ thuật cha: {agg['technique_parent']}/{agg['judged']}",
              f"- Báo động giả (seed không thuộc tấn công bị kết luận độc hại/đáng ngờ): {agg['false_alarm_seeds']}/{agg['benign_seeds']} ({_pct(agg['false_alarm_rate'])})",
              f"- Luật: {agg['rules']} sinh ra, {agg['rules_validated']} được pySigma xác nhận, {agg['rules_supported']} backtest được",
              f"- Luật nhắm vào tiến trình tấn công mà thực sự bắt được nó: {agg['attack_rules_with_tp']}/{agg['attack_rules']}",
              f"- Luật khớp nhầm trên chính log kịch bản: {agg['rules_with_own_fp']}",
              f"- Khớp nhầm trên log lành tính tách riêng: {agg['benign_fp']} lần trên {agg['benign_events']} sự kiện đã đánh giá "
              f"({benign_rate} trên 1000 sự kiện); {agg['rules_with_benign_fp']} luật có ít nhất một lần khớp nhầm",
              "", "## Giới hạn khi đọc số liệu", "",
              "- Số kịch bản ít: tỷ lệ chỉ mang tính chỉ báo, không phải ước lượng thống kê.",
              "- Seed providers được viết trước khi xem kết quả; kỹ thuật không có dấu hiệu nào trong số đó sẽ bị bỏ sót (seed recall thấp là kết quả thật).",
              "- FP trên log lành tính chỉ đáng tin khi log đó đủ dài, đa dạng và tuyệt đối không chứa tấn công; "
              "cấu hình Sysmon ghi rất ít sự kiện mạng nên luật loại network_connection có ít dữ liệu để thử.",
              "- Kết luận của mô hình ngôn ngữ có tính ngẫu nhiên: nên chạy lại vài lần và báo cáo khoảng dao động."]
    for s in scores:
        for error in s.errors:
            lines.append(f"- Lỗi ở {s.id}: {error}")
    return "\n".join(lines) + "\n"


# ------------------------------------------------------------ dòng lệnh

def main() -> int:
    from dotenv import load_dotenv

    ap = argparse.ArgumentParser(description="Đánh giá hệ thống trên nhiều kịch bản")
    ap.add_argument("--config", default="scenarios/evaluation.yaml")
    ap.add_argument("--seeds-only", action="store_true", help="chỉ đo khả năng tìm seed, không gọi AI")
    ap.add_argument("--yes-wipe", action="store_true", help="XÁC NHẬN cho phép xóa đồ thị Neo4j hiện tại")
    ap.add_argument("--min-score", type=int, default=4)
    ap.add_argument("--max-seeds", type=int, default=10)
    ap.add_argument("--out", default="data/eval")
    ap.add_argument("--lang", default="Vietnamese")
    ap.add_argument("--model", default=None)
    ap.add_argument("--timeout", type=int, default=None)
    args = ap.parse_args()

    if not args.yes_wipe:
        print("Lệnh này XÓA toàn bộ đồ thị Neo4j hiện tại trước mỗi kịch bản. Thêm --yes-wipe để xác nhận.")
        return 2

    load_dotenv()
    from src.graph.ingest import ensure_jsonl, ingest_log
    from src.graph.loader import GraphLoader
    from src.hunt.pipeline import hunt
    from src.hunt.seeds import find_seeds
    from src.hunt.trace import Tracer

    with open(args.config, encoding="utf-8") as f:
        config = yaml.safe_load(f) or {}
    scenarios = config.get("scenarios") or []
    if not scenarios:
        print(f"Không có kịch bản nào trong {args.config}")
        return 2

    benign_events: Dict[str, List[LogEvent]] = {}
    for path in config.get("benign_logs") or []:
        benign_events[path] = load_events(ensure_jsonl(path)[0])
        print(f"Log lành tính {path}: {len(benign_events[path])} sự kiện")

    uri, user, password = (os.environ[k] for k in ("NEO4J_URI", "NEO4J_USER", "NEO4J_PASSWORD"))
    llm = None
    if not args.seeds_only:
        from src.agent.llm import LLMClient
        llm = LLMClient(model=args.model, timeout_seconds=args.timeout)

    run_dir = os.path.join(args.out, datetime.now().strftime("%Y%m%d_%H%M%S"))
    os.makedirs(run_dir, exist_ok=True)
    loader, tracer = GraphLoader(uri, user, password), Tracer(uri, user, password)
    scores: List[ScenarioScore] = []
    try:
        for scenario in scenarios:
            sid = scenario["id"]
            print(f"\n=== {sid} ({scenario.get('technique', '?')}) ===")
            jsonl, _ = ensure_jsonl(scenario["log"])
            ingest_log(jsonl, loader, wipe=True)
            events = load_events(jsonl)

            seeds = find_seeds(tracer, args.min_score, args.max_seeds)
            trace_guids = {s.key: {guid_of(p.key) for p in tracer.trace(s.key).processes} for s in seeds}
            print(f"  {len(events)} sự kiện -> {len(seeds)} seed: " + ", ".join(f"{s.name}({s.score})" for s in seeds))

            results: List[HuntResult] = []
            if seeds and llm is not None:
                results = hunt(tracer, llm, seeds, language=args.lang, out_dir=os.path.join(run_dir, sid))

            neutral = {str(g).lower() for other in scenarios if other["id"] != sid and other["log"] == scenario["log"]
                       for g in other.get("attack_guids") or []}
            score = score_scenario(scenario, seeds, trace_guids, results, events, benign_events, neutral)
            scores.append(score)
            print(f"  tìm thấy seed tấn công: {'có' if score.seed_found else 'KHÔNG'}"
                  + (f" | kết luận: {score.attack_verdict}" if score.attack_verdict else ""))
    finally:
        loader.close()
        tracer.close()

    agg = aggregate(scores)
    meta = {"started": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "model": llm.model if llm else None,
            "min_score": args.min_score, "benign_logs": len(benign_events)}
    with open(os.path.join(run_dir, "evaluation.json"), "w", encoding="utf-8") as f:
        json.dump({"meta": meta, "aggregate": agg, "scenarios": [asdict(s) for s in scores]},
                  f, ensure_ascii=False, indent=2)
    report_path = os.path.join(run_dir, "evaluation_report.md")
    with open(report_path, "w", encoding="utf-8") as f:
        f.write(render_markdown(scores, agg, meta))
    print(f"\nSeed recall: {agg['seed_found']}/{agg['scenarios']}")
    print(f"Báo cáo: {report_path}")
    if llm:
        print(f"Token: {llm.usage['input_tokens']} vào / {llm.usage['output_tokens']} ra")
    return 0


if __name__ == "__main__":
    sys.exit(main())