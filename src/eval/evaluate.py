r"""Evaluate the system on several attack scenarios and on separate (held-out) benign logs.

For each scenario (one Sysmon log + the ProcessGuids of the attack processes):
  1. Load the log into a clean graph and find seeds automatically (src.hunt.seeds).
  2. "Seed recall": does any seed's trace contain an attack process?
  3. The AI assesses the seeds (skipped with --seeds-only):
       - correct verdict (malicious/suspicious) for the attack seed?
       - is the expected ATT&CK technique reported (exact, or at parent-technique level)?
       - a seed NOT belonging to the attack judged malicious/suspicious is a "false alarm".
  4. The generated Sigma rules (single-event and correlation) are backtested on the scenario log
     (does the rule catch the attack, does it misfire) and on the held-out benign logs (number of
     false matches). The report compares single-event with correlation rules.
  5. Optional (--flat): a flat-log baseline in which the AI only sees the seed's own events, to
     measure what the graph context adds (src.eval.flat_baseline).

WARNING: this command DELETES the current Neo4j graph before each scenario (so that logs never
mix), therefore --yes-wipe is mandatory.

Run from the project root, inside .venv:
    python -m src.eval.evaluate --seeds-only --yes-wipe      # free: seeding only
    python -m src.eval.evaluate --yes-wipe                    # full run (calls the AI)
    python -m src.eval.evaluate --yes-wipe --flat             # full run + flat-log baseline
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
from src.eval.chain_backtest import evaluate_chain, load_chain_text
from src.hunt.pipeline import HuntResult
from src.hunt.seeds import SeedCandidate

ALERT_VERDICTS = ("malicious", "suspicious")


# ------------------------------------------------------------ data structures

@dataclass
class RuleScore:
    title: str
    seed_name: str
    category: str = "?"
    validated: bool = False
    supported: bool = True
    error: Optional[str] = None
    tp: int = 0                      # attack events caught by the rule (scenario log)
    positives: int = 0               # attack events in the rule's log source
    fp_own: int = 0                  # false matches on the scenario log
    benign_fp: int = 0               # matches on benign logs (every match is an FP)
    benign_events: int = 0           # benign events evaluated


@dataclass
class ChainScore:
    """Score of one correlation rule. The unit is the PROCESS (one match = one anchor process)."""
    title: str
    seed_name: str
    validated: bool = False
    supported: bool = True
    error: Optional[str] = None
    tp: int = 0                      # attack processes caught by the chain
    positives: int = 0               # attack processes present in the scenario log
    fp_own: int = 0                  # benign processes matched on the scenario log
    benign_fp: int = 0               # processes matched on the benign logs
    benign_anchors: int = 0          # benign processes considered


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
    chains: List[ChainScore] = field(default_factory=list)
    # Flat-log baseline (not run unless flat_ran). Same seeds, same model; the AI only sees the seed's own events.
    flat_ran: bool = False
    flat_verdict: Optional[str] = None
    flat_verdict_ok: Optional[bool] = None
    flat_technique_exact: Optional[bool] = None
    flat_technique_parent: Optional[bool] = None
    flat_false_alarm_seeds: int = 0
    flat_rules: List[RuleScore] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


# ------------------------------------------------------------ scoring (pure logic)

def guid_of(key: str) -> str:
    """'DESKTOP|{guid}' -> '{guid}' (lower case)."""
    return key.split("|", 1)[-1].lower()


def neutral_guids_for(scenario: dict, scenarios: List[dict]) -> Set[str]:
    """GUIDs treated as neutral when scoring `scenario`.

    The attack processes of EVERY other scenario (whichever log they are in, because an uncleaned
    log may carry the history of an earlier scenario) plus the scenario's own `neutral_guids`.
    """
    neutral = {str(g).lower() for other in scenarios if other["id"] != scenario["id"]
               for g in other.get("attack_guids") or []}
    neutral |= {str(g).lower() for g in scenario.get("neutral_guids") or []}
    return neutral


def technique_match(expected: str, found_ids: List[str]) -> Tuple[bool, bool]:
    """(exact match, parent-technique match). E.g. expected T1053.005, found T1053.002 -> (False, True)."""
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
        report = evaluate_rule(compiled, events, scenario_id, set(), set())   # every match is an FP
        score.benign_fp += len(report.matches)
        score.benign_events += report.evaluated
    return score


def _score_chain(chain_yaml: str, seed_name: str, validated: bool, attack: Set[str], neutral: Set[str],
                 scenario_events: List[LogEvent], benign_events: Dict[str, List[LogEvent]],
                 scenario_id: str) -> List[ChainScore]:
    compiled, skipped = load_chain_text(chain_yaml, "eval")
    scores = [ChainScore(title=title, seed_name=seed_name, validated=validated, supported=False, error=why)
              for title, why in skipped]
    for chain in compiled:
        score = ChainScore(title=chain.title, seed_name=seed_name, validated=validated)
        own = evaluate_chain(chain, scenario_events, scenario_id, attack, neutral)
        score.tp, score.positives, score.fp_own = own.tp or 0, own.positives or 0, own.fp or 0
        for events in benign_events.values():
            report = evaluate_chain(chain, events, scenario_id, set(), set())     # every match is an FP
            score.benign_fp += len(report.matches)
            score.benign_anchors += report.anchors
        scores.append(score)
    return scores


def score_scenario(scenario: dict, seeds: List[SeedCandidate], trace_guids: Dict[str, Set[str]],
                   results: List[HuntResult], scenario_events: List[LogEvent],
                   benign_events: Dict[str, List[LogEvent]], neutral_guids: Set[str],
                   flat_results: Optional[List[HuntResult]] = None) -> ScenarioScore:
    """Score one scenario from existing results (no Neo4j or AI calls)."""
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
        best = attack_seeds[0]                                  # seeds are sorted by descending score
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
        if result.chains:
            for rule in result.chains.rules:
                score.chains.extend(_score_chain(
                    rule.yaml, result.seed.name or "?", rule.validated, attack, neutral_guids,
                    scenario_events, benign_events, sid))
    if flat_results is not None:
        score.flat_ran = True
        flat_by_key = {r.seed.key: r for r in flat_results}
        if attack_seeds:
            flat = flat_by_key.get(attack_seeds[0].key)
            if flat and flat.assessment:
                ids = [t.id for t in flat.assessment.techniques]
                score.flat_verdict = flat.assessment.verdict
                score.flat_verdict_ok = flat.assessment.verdict in ALERT_VERDICTS
                score.flat_technique_exact, score.flat_technique_parent = technique_match(score.technique, ids)
            elif flat and flat.error:
                score.errors.append(f"[flat log] {attack_seeds[0].name}: {flat.error}")
        for seed in seeds:
            flat = flat_by_key.get(seed.key)
            if kinds[seed.key] == "benign" and flat and flat.assessment and flat.assessment.verdict in ALERT_VERDICTS:
                score.flat_false_alarm_seeds += 1
        for flat in flat_results:
            if flat.sigma:
                for rule in flat.sigma.rules:
                    score.flat_rules.append(_score_rule(
                        rule.yaml, flat.seed.name or "?", flat.seed.name or "?", rule.validated, attack,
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
    chains = [c for s in scores for c in s.chains]
    chains_ok = [c for c in chains if c.supported]
    attack_chains = [c for c in chains_ok if c.positives > 0]
    flat_scores = [s for s in scores if s.flat_ran]
    flat_found = [s for s in flat_scores if s.seed_found]
    flat_judged = [s for s in flat_found if s.flat_verdict is not None]
    graph_judged_same = [s for s in flat_judged if s.attack_verdict is not None]
    flat_rules = [r for s in flat_scores for r in s.flat_rules]
    flat_supported = [r for r in flat_rules if r.supported]
    flat_attack = [r for r in flat_supported if r.positives > 0]
    flat_benign_events = sum(r.benign_events for r in flat_supported)
    flat_benign_fp = sum(r.benign_fp for r in flat_supported)
    return {
        "flat_ran": len(flat_scores),
        "flat_judged": len(flat_judged),
        "flat_verdict_ok": sum(1 for s in flat_judged if s.flat_verdict_ok),
        "flat_graph_verdict_ok_same_set": sum(1 for s in graph_judged_same if s.verdict_ok),
        "flat_technique_exact": sum(1 for s in flat_judged if s.flat_technique_exact),
        "flat_technique_parent": sum(1 for s in flat_judged if s.flat_technique_parent),
        "flat_graph_technique_exact_same_set": sum(1 for s in graph_judged_same if s.technique_exact),
        "flat_graph_technique_parent_same_set": sum(1 for s in graph_judged_same if s.technique_parent),
        "flat_false_alarm_seeds": sum(s.flat_false_alarm_seeds for s in flat_scores),
        "flat_graph_false_alarm_seeds": sum(s.false_alarm_seeds for s in flat_scores),
        "flat_benign_seeds": sum(s.benign_seeds for s in flat_scores),
        "flat_rules": len(flat_rules),
        "flat_rules_validated": sum(1 for r in flat_rules if r.validated),
        "flat_rules_supported": len(flat_supported),
        "flat_attack_rules": len(flat_attack),
        "flat_attack_rules_with_tp": sum(1 for r in flat_attack if r.tp > 0),
        "flat_rules_with_own_fp": sum(1 for r in flat_supported if r.fp_own > 0),
        "flat_benign_fp": flat_benign_fp,
        "flat_benign_events": flat_benign_events,
        "flat_rules_with_benign_fp": sum(1 for r in flat_supported if r.benign_fp > 0),
        "flat_graph_rules": sum(len(s.rules) for s in flat_scores),
        "flat_graph_rules_supported": sum(1 for s in flat_scores for r in s.rules if r.supported),
        "flat_graph_attack_rules": sum(1 for s in flat_scores for r in s.rules if r.supported and r.positives > 0),
        "flat_graph_attack_rules_with_tp": sum(1 for s in flat_scores for r in s.rules
                                               if r.supported and r.positives > 0 and r.tp > 0),
        "flat_graph_rules_with_own_fp": sum(1 for s in flat_scores for r in s.rules if r.supported and r.fp_own > 0),
        "flat_graph_rules_with_benign_fp": sum(1 for s in flat_scores for r in s.rules
                                               if r.supported and r.benign_fp > 0),
        "chains": len(chains),
        "chains_validated": sum(1 for c in chains if c.validated),
        "chains_supported": len(chains_ok),
        "attack_chains": len(attack_chains),
        "attack_chains_with_tp": sum(1 for c in attack_chains if c.tp > 0),
        "chains_with_own_fp": sum(1 for c in chains_ok if c.fp_own > 0),
        "chain_benign_fp": sum(c.benign_fp for c in chains_ok),
        "chain_benign_anchors": sum(c.benign_anchors for c in chains_ok),
        "chains_with_benign_fp": sum(1 for c in chains_ok if c.benign_fp > 0),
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


# ------------------------------------------------------------ reporting

def _pct(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def _yn(value: Optional[bool]) -> str:
    return "-" if value is None else ("yes" if value else "no")


def render_markdown(scores: List[ScenarioScore], agg: Dict[str, Any], meta: Dict[str, Any]) -> str:
    lines = ["# Evaluation Results", "",
             f"- Run: {meta.get('started', '?')} | model: `{meta.get('model', '(no AI)')}`",
             f"- Seed threshold: {meta.get('min_score', '?')} points | held-out benign logs: {meta.get('benign_logs', 0)} file(s)", "",
             "## Per scenario", "",
             "| Scenario | Technique | Events | Seeds | Attack seed found | Verdict | Verdict correct | ATT&CK exact | ATT&CK (parent) | False alarms | Rules |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for s in scores:
        found = f"yes (rank {s.attack_seed_rank}: {s.attack_seed})" if s.seed_found else "NO"
        lines.append(f"| {s.id} | {s.technique} | {s.n_events} | {s.n_seeds} | {found} | {s.attack_verdict or '-'} | "
                     f"{_yn(s.verdict_ok)} | {_yn(s.technique_exact)} | {_yn(s.technique_parent)} | "
                     f"{s.false_alarm_seeds}/{s.benign_seeds} | {len(s.rules)} |")
    lines += ["", "## Single-event Sigma rules (backtest)", "",
              "| Scenario | Rule | Log source | pySigma | TP / attack events | FP on scenario log | FP on benign logs |",
              "|---|---|---|---|---|---|---|"]
    for s in scores:
        for r in s.rules:
            if not r.supported:
                lines.append(f"| {s.id} | {r.title[:60]} | - | - | not evaluable: {str(r.error)[:60]} | - | - |")
                continue
            lines.append(f"| {s.id} | {r.title[:60]} | {r.category} | {'valid' if r.validated else 'not validated'} | "
                         f"{r.tp}/{r.positives} | {r.fp_own} | {r.benign_fp}/{r.benign_events} |")
    lines += ["", "## Correlation rules (backtest)", "",
              "| Scenario | Rule | pySigma | TP / attack processes | FP on scenario log (processes) | FP on benign logs (processes) |",
              "|---|---|---|---|---|---|"]
    for s in scores:
        for c in s.chains:
            if not c.supported:
                lines.append(f"| {s.id} | {c.title[:60]} | - | not evaluable: {str(c.error)[:60]} | - | - |")
                continue
            lines.append(f"| {s.id} | {c.title[:60]} | {'valid' if c.validated else 'not validated'} | "
                         f"{c.tp}/{c.positives} | {c.fp_own} | {c.benign_fp}/{c.benign_anchors} |")
    benign_rate = "n/a" if agg["benign_fp_per_1000"] is None else f"{agg['benign_fp_per_1000']:.2f}"
    lines += ["", "## Summary", "",
              f"- Seed recall: **{agg['seed_found']}/{agg['scenarios']}** ({_pct(agg['seed_recall'])})",
              f"- Correct verdicts (scenarios with an assessed attack seed): **{agg['verdict_ok']}/{agg['judged']}** ({_pct(agg['verdict_accuracy'])})",
              f"- ATT&CK exact match: {agg['technique_exact']}/{agg['judged']} | parent-technique match: {agg['technique_parent']}/{agg['judged']}",
              f"- False alarms (non-attack seeds judged malicious/suspicious): {agg['false_alarm_seeds']}/{agg['benign_seeds']} ({_pct(agg['false_alarm_rate'])})",
              f"- Rules: {agg['rules']} generated, {agg['rules_validated']} validated by pySigma, {agg['rules_supported']} backtestable",
              f"- Rules targeting the attack that actually catch it: {agg['attack_rules_with_tp']}/{agg['attack_rules']}",
              f"- Rules with false matches on the scenario log: {agg['rules_with_own_fp']}",
              f"- False matches on held-out benign logs: {agg['benign_fp']} on {agg['benign_events']} evaluated events "
              f"({benign_rate} per 1,000 events); {agg['rules_with_benign_fp']} rule(s) with at least one false match",
              "", "## Single-event vs correlation rules", "",
              "| | Single-event | Correlation |", "|---|---|---|",
              f"| Generated / backtestable | {agg['rules']} / {agg['rules_supported']} | {agg['chains']} / {agg['chains_supported']} |",
              f"| Targeting the attack and catching it | {agg['attack_rules_with_tp']}/{agg['attack_rules']} | {agg['attack_chains_with_tp']}/{agg['attack_chains']} |",
              f"| Rules with false matches on the scenario log | {agg['rules_with_own_fp']}/{agg['rules_supported']} | {agg['chains_with_own_fp']}/{agg['chains_supported']} |",
              f"| Rules with false matches on benign logs | {agg['rules_with_benign_fp']}/{agg['rules_supported']} | {agg['chains_with_benign_fp']}/{agg['chains_supported']} |",
              f"| Total false matches on benign logs (unit) | {agg['benign_fp']} (events) | {agg['chain_benign_fp']} (processes) |",
              "", "Note: the units of the last row differ (events vs processes); compare only the share of rules with false matches.",
              "", "## Reading the numbers", "",
              "- Few scenarios: rates are indicative, not statistical estimates.",
              "- Seed providers were written before looking at results; techniques without any of their indicators are missed (low seed recall is a genuine result).",
              "- Benign-log FPs are only meaningful if that log is long, varied and strictly attack-free; "
              "the Sysmon configuration logs few network events, so network_connection rules have little data to test on.",
              "- Language-model verdicts are stochastic: repeat the run several times and report the spread."]
    if agg["flat_ran"]:
        lines += _flat_section(scores, agg)
    for s in scores:
        for error in s.errors:
            lines.append(f"- Error in {s.id}: {error}")
    return "\n".join(lines) + "\n"


def _flat_section(scores: List[ScenarioScore], agg: Dict[str, Any]) -> List[str]:
    n = agg["flat_judged"]
    lines = ["", "## Graph vs flat log", "",
             "Same seeds, same model, same prompts. Flat log: the AI only sees the events of the seed process itself "
             "(no ancestors, no descendants, no cross-process FACTS). The seed list is still chosen with the graph.", "",
             "| Scenario | Verdict (graph) | Verdict (flat) | ATT&CK exact (graph) | ATT&CK exact (flat) | Rules (graph / flat) |",
             "|---|---|---|---|---|---|"]
    for s in scores:
        if not s.flat_ran:
            continue
        lines.append(f"| {s.id} | {s.attack_verdict or '-'} | {s.flat_verdict or '-'} | {_yn(s.technique_exact)} | "
                     f"{_yn(s.flat_technique_exact)} | {len(s.rules)} / {len(s.flat_rules)} |")
    lines += ["", "| Metric | Graph | Flat log |", "|---|---|---|",
              f"| Correct verdict (attack seed) | {agg['flat_graph_verdict_ok_same_set']}/{n} | {agg['flat_verdict_ok']}/{n} |",
              f"| ATT&CK exact match | {agg['flat_graph_technique_exact_same_set']}/{n} | {agg['flat_technique_exact']}/{n} |",
              f"| ATT&CK parent-technique match | {agg['flat_graph_technique_parent_same_set']}/{n} | {agg['flat_technique_parent']}/{n} |",
              f"| False alarms (benign seeds judged malicious/suspicious) | {agg['flat_graph_false_alarm_seeds']}/{agg['flat_benign_seeds']} | {agg['flat_false_alarm_seeds']}/{agg['flat_benign_seeds']} |",
              f"| Rules generated / backtestable | {agg['flat_graph_rules']} / {agg['flat_graph_rules_supported']} | {agg['flat_rules']} / {agg['flat_rules_supported']} |",
              f"| Rules targeting the attack and catching it | {agg['flat_graph_attack_rules_with_tp']}/{agg['flat_graph_attack_rules']} | {agg['flat_attack_rules_with_tp']}/{agg['flat_attack_rules']} |",
              f"| Rules with false matches on the scenario log | {agg['flat_graph_rules_with_own_fp']}/{agg['flat_graph_rules_supported']} | {agg['flat_rules_with_own_fp']}/{agg['flat_rules_supported']} |",
              f"| Rules with false matches on benign logs | {agg['flat_graph_rules_with_benign_fp']}/{agg['flat_graph_rules_supported']} | {agg['flat_rules_with_benign_fp']}/{agg['flat_rules_supported']} |",
              "", "Note: indicative only with few scenarios; AI verdicts vary between runs, so repeat the run. "
              "The flat variant still sees the Parent* fields of the seed's own creation event (to keep the baseline fair)."]
    return lines


# ------------------------------------------------------------ command line

def main() -> int:
    from dotenv import load_dotenv

    ap = argparse.ArgumentParser(description="Evaluate the system on several scenarios")
    ap.add_argument("--config", default="scenarios/evaluation.yaml")
    ap.add_argument("--seeds-only", action="store_true", help="measure seeding only, no AI calls")
    ap.add_argument("--yes-wipe", action="store_true", help="CONFIRM that the current Neo4j graph may be deleted")
    ap.add_argument("--min-score", type=int, default=4)
    ap.add_argument("--max-seeds", type=int, default=10)
    ap.add_argument("--out", default="data/eval")
    ap.add_argument("--no-chains", action="store_true", help="do not generate correlation rules")
    ap.add_argument("--flat", action="store_true",
                    help="also run the flat-log baseline (the AI only sees the seed's own events) for comparison")
    ap.add_argument("--lang", default="English", help="language of the AI narrative fields")
    ap.add_argument("--model", default=None)
    ap.add_argument("--timeout", type=int, default=None)
    args = ap.parse_args()

    if not args.yes_wipe:
        print("This command DELETES the whole Neo4j graph before each scenario. Add --yes-wipe to confirm.")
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
        print(f"No scenarios in {args.config}")
        return 2

    benign_events: Dict[str, List[LogEvent]] = {}
    for path in config.get("benign_logs") or []:
        benign_events[path] = load_events(ensure_jsonl(path)[0])
        print(f"Benign log {path}: {len(benign_events[path])} events")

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
            print(f"  {len(events)} events -> {len(seeds)} seed(s): " + ", ".join(f"{s.name}({s.score})" for s in seeds))

            results: List[HuntResult] = []
            if seeds and llm is not None:
                results = hunt(tracer, llm, seeds, language=args.lang, with_chains=not args.no_chains,
                               out_dir=os.path.join(run_dir, sid))

            flat_results = None
            if args.flat and seeds and llm is not None:
                from src.eval.flat_baseline import FlatTracer, load_flat_events
                flat_results = hunt(FlatTracer(load_flat_events(jsonl)), llm, seeds, language=args.lang,
                                    with_chains=False, out_dir=os.path.join(run_dir, sid, "flat"))

            neutral = neutral_guids_for(scenario, scenarios)
            score = score_scenario(scenario, seeds, trace_guids, results, events, benign_events, neutral,
                                   flat_results=flat_results)
            scores.append(score)
            print(f"  attack seed found: {'yes' if score.seed_found else 'NO'}"
                  + (f" | verdict: {score.attack_verdict}" if score.attack_verdict else ""))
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
    print(f"Report: {report_path}")
    if llm:
        print(f"Tokens: {llm.usage['input_tokens']} in / {llm.usage['output_tokens']} out")
    return 0


if __name__ == "__main__":
    sys.exit(main())
