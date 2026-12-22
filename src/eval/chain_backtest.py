r"""Backtest Sigma CORRELATION rules on raw Sysmon logs and score them against labels.

Reads the rule files produced by src.agent.chain_gen: several base rules (one per step, each with a
`name`) and one `correlation` rule referencing them. Only the Sigma subset that the system
generates is supported:
    type     : temporal_ordered (in order) or temporal (any order)
    group-by : ONE key, either a field name (ProcessGuid) or an alias defined in `aliases`
    timespan : <number><s|m|h|d>
Anything else (event_count, value_count, several group-by keys...) is reported as "unsupported".

Matching: events matching each step are grouped by the group-by key (one anchor process = one
key); a key "matches" when events for every step are found, in order, within `timespan`. Each
anchor process yields at most one match.

Scoring (same convention as src.eval.backtest, but counted per CHAIN instead of per event):
  - a match involving a process in positive_guids    -> TP
  - a match involving a neutral GUID                 -> neutral
  - every other match                                -> FP (matched benign activity)

Run from the project root:
    python -m src.eval.chain_backtest --log data/raw/sysmon_test.jsonl --rules "data/runs/*/*.chain.yml"
    python -m src.eval.chain_backtest --log data/raw/sysmon_test.jsonl --labels scenarios/labels.yaml
"""
import argparse
import glob
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Dict, Iterable, List, Optional, Set, Tuple

import yaml

from src.eval.backtest import (CompiledRule, LogEvent, UnsupportedRule, _event_summary, compile_rule,
                               load_events)
from src.eval.logstats import parse_time

_TIMESPAN = re.compile(r"^\s*(\d+)\s*([smhd])\s*$", re.IGNORECASE)
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


# ------------------------------------------------------------ compilation

@dataclass
class ChainStep:
    name: str
    rule: CompiledRule
    key_field: str                      # field used as the group-by key for this step


@dataclass
class CompiledChain:
    title: str
    source: str
    ordered: bool
    steps: List[ChainStep]
    timespan: timedelta
    level: str = "?"


def parse_timespan(text: str) -> timedelta:
    match = _TIMESPAN.match(str(text))
    if not match:
        raise UnsupportedRule(f"cannot parse timespan: {text!r}")
    return timedelta(seconds=int(match.group(1)) * _UNITS[match.group(2).lower()])


def compile_chain(corr_doc: dict, base_docs: Dict[str, dict], source: str) -> CompiledChain:
    """Build a CompiledChain from a correlation rule and its base rules (looked up by name or id)."""
    corr = corr_doc.get("correlation") or {}
    kind = corr.get("type")
    if kind not in ("temporal_ordered", "temporal"):
        raise UnsupportedRule(f"correlation.type {kind!r} is not supported (only temporal_ordered, temporal)")
    group_by = corr.get("group-by") or []
    if len(group_by) != 1:
        raise UnsupportedRule("exactly one group-by key is supported")
    key = str(group_by[0])
    mapping = {}
    aliases = corr.get("aliases") or {}
    if key in aliases:
        mapping = {str(rule): str(fld) for rule, fld in (aliases[key] or {}).items()}

    references = corr.get("rules") or []
    if len(references) < 2:
        raise UnsupportedRule("a correlation rule needs at least 2 base rules")
    steps: List[ChainStep] = []
    for ref in references:
        doc = base_docs.get(str(ref))
        if doc is None:
            raise UnsupportedRule(f"referenced base rule not found: {ref!r}")
        steps.append(ChainStep(name=str(ref), rule=compile_rule(doc, source),
                               key_field=mapping.get(str(ref), key)))
    return CompiledChain(title=str(corr_doc.get("title", "?")), source=source, ordered=kind == "temporal_ordered",
                         steps=steps, timespan=parse_timespan(corr.get("timespan", "")),
                         level=str(corr_doc.get("level", "?")))


def load_chain_text(text: str, source: str) -> Tuple[List[CompiledChain], List[Tuple[str, str]]]:
    """Like load_chain_rules, but from YAML text already in memory."""
    docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
    base: Dict[str, dict] = {}
    for doc in docs:
        if "correlation" not in doc:
            for ident in (doc.get("name"), doc.get("id")):
                if ident:
                    base[str(ident)] = doc
    chains: List[CompiledChain] = []
    skipped: List[Tuple[str, str]] = []
    for doc in docs:
        if "correlation" not in doc:
            continue
        try:
            chains.append(compile_chain(doc, base, source))
        except UnsupportedRule as exc:
            skipped.append((str(doc.get("title", "?")), str(exc)))
        except re.error as exc:
            skipped.append((str(doc.get("title", "?")), f"invalid regex: {exc}"))
    return chains, skipped


def load_chain_rules(path: str) -> Tuple[List[CompiledChain], List[Tuple[str, str]]]:
    """Read a correlation rule file. Returns (compiled chains, [(title, skip reason)])."""
    with open(path, encoding="utf-8") as f:
        return load_chain_text(f.read(), path)


# ------------------------------------------------------------ chain matching

@dataclass
class ChainMatch:
    anchor: str                                   # group-by value (ProcessGuid of the anchor)
    events: List[LogEvent]                        # matched events, one per step
    label: str = "match"                          # TP / FP / neutral / match
    guids: Set[str] = field(default_factory=set)  # every process involved in the match


@dataclass
class ChainReport:
    title: str
    source: str
    scenario: str
    anchors: int                                  # processes with events in the chain's log sources
    positives: Optional[int]                      # attack processes present in the log (None = unlabelled)
    matches: List[ChainMatch] = field(default_factory=list)
    tp: Optional[int] = None
    fp: Optional[int] = None
    neutral: int = 0
    step_counts: List[int] = field(default_factory=list)   # matching events per step (shows which step blocks)

    @property
    def recall(self) -> Optional[float]:
        return None if not self.positives else (self.tp or 0) / self.positives

    @property
    def precision(self) -> Optional[float]:
        if self.tp is None or self.fp is None or (self.tp + self.fp) == 0:
            return None
        return self.tp / (self.tp + self.fp)


def _timed(events: Iterable[LogEvent]) -> List[Tuple[datetime, int, LogEvent]]:
    out = []
    for index, event in enumerate(events):
        moment = parse_time(event.time)
        if moment is not None:
            out.append((moment, index, event))
    out.sort(key=lambda item: (item[0], item[1]))
    return out


def _match_ordered(per_step: List[List[Tuple[datetime, int, LogEvent]]],
                   span: timedelta) -> Optional[List[LogEvent]]:
    """Is there a chronological sequence of events (one per step) that fits within `span`?"""
    for start_time, start_index, start_event in per_step[0]:
        chosen = [start_event]
        cursor = (start_time, start_index)
        ok = True
        for pool in per_step[1:]:
            nxt = next((item for item in pool if (item[0], item[1]) >= cursor), None)
            if nxt is None or nxt[0] - start_time > span:
                ok = False
                break
            chosen.append(nxt[2])
            cursor = (nxt[0], nxt[1])
        if ok:
            return chosen
    return None


def _match_unordered(per_step: List[List[Tuple[datetime, int, LogEvent]]],
                     span: timedelta) -> Optional[List[LogEvent]]:
    merged = sorted(((t, i, e, s) for s, pool in enumerate(per_step) for t, i, e in pool),
                    key=lambda x: (x[0], x[1]))
    for start_time, _, _, _ in merged:
        chosen: Dict[int, LogEvent] = {}
        for t, _, event, step in merged:
            if t < start_time:
                continue
            if t - start_time > span:
                break
            chosen.setdefault(step, event)
        if len(chosen) == len(per_step):
            return [chosen[s] for s in range(len(per_step))]
    return None


def evaluate_chain(chain: CompiledChain, events: Iterable[LogEvent], scenario: str = "-",
                   positive_guids: Optional[Set[str]] = None,
                   neutral_guids: Optional[Set[str]] = None) -> ChainReport:
    events = list(events)
    labelled = positive_guids is not None
    positive_guids = positive_guids or set()
    neutral_guids = neutral_guids or set()

    # events matching each step, grouped by key
    groups: List[Dict[str, List[LogEvent]]] = []
    anchors: Set[str] = set()
    for step in chain.steps:
        by_key: Dict[str, List[LogEvent]] = {}
        for event in events:
            if event.event_id not in step.rule.event_ids:
                continue
            value = event.fields.get(step.key_field)
            if value:
                anchors.add(value.lower())
            if value and step.rule.predicate(event.fields):
                by_key.setdefault(value.lower(), []).append(event)
        groups.append(by_key)

    report = ChainReport(
        title=chain.title, source=chain.source, scenario=scenario, anchors=len(anchors),
        positives=(len({e.guid for e in events if e.guid in positive_guids}) if labelled else None),
        step_counts=[sum(len(v) for v in g.values()) for g in groups])
    if labelled:
        report.tp = report.fp = 0

    matcher = _match_ordered if chain.ordered else _match_unordered
    covered: Set[str] = set()
    for key in sorted(set.intersection(*(set(g) for g in groups))):
        found = matcher([_timed(g[key]) for g in groups], chain.timespan)
        if found is None:
            continue
        match = ChainMatch(anchor=key, events=found,
                           guids={key} | {e.guid for e in found if e.guid})
        if not labelled:
            match.label = "match"
        elif match.guids & positive_guids:
            match.label = "TP"
            covered |= match.guids & positive_guids
        elif match.guids & neutral_guids:
            match.label = "neutral"
            report.neutral += 1
        else:
            match.label = "FP"
            report.fp += 1
        report.matches.append(match)
    if labelled:
        report.tp = len(covered)
    return report


# ------------------------------------------------------------ reporting

def format_chain_report(report: ChainReport, show: int = 5) -> str:
    lines = [f"Correlation rule: {report.title}",
             f"  scenario: {report.scenario} | file: {os.path.basename(report.source)}",
             f"  processes considered: {report.anchors} | matching events per step: {report.step_counts} | "
             f"full-chain matches: {len(report.matches)}"]
    if report.tp is not None:
        recall = "n/a" if report.recall is None else f"{report.recall:.0%}"
        precision = "n/a" if report.precision is None else f"{report.precision:.0%}"
        lines.append(f"  TP={report.tp}/{report.positives} (recall {recall}) | FP={report.fp} "
                     f"(precision {precision}) | neutral={report.neutral}")
    for match in report.matches[:show]:
        lines.append(f"    [{match.label}] anchor process {match.anchor}")
        lines += [f"        {e.time}  {_event_summary(e)}" for e in match.events]
    if len(report.matches) > show:
        lines.append(f"    ... and {len(report.matches) - show} more match(es)")
    return "\n".join(lines)


def report_to_dict(report: ChainReport) -> dict:
    return {"title": report.title, "source": report.source, "scenario": report.scenario,
            "anchors": report.anchors, "positives": report.positives, "tp": report.tp, "fp": report.fp,
            "neutral": report.neutral, "recall": report.recall, "precision": report.precision,
            "step_counts": report.step_counts,
            "matches": [{"anchor": m.anchor, "label": m.label,
                         "events": [{"time": e.time, "summary": _event_summary(e)} for e in m.events]}
                        for m in report.matches]}


# ------------------------------------------------------------ command line

def _expand(patterns: Iterable[str]) -> List[str]:
    paths: List[str] = []
    for pattern in patterns:
        found = sorted(glob.glob(pattern))
        paths.extend(found if found else [pattern])
    return paths


def run_labelled_chains(events: List[LogEvent], labels_path: str,
                        skipped_out: List[str]) -> List[ChainReport]:
    """Like src.eval.backtest.run_labelled, but reads each scenario's `chain_files` key."""
    with open(labels_path, encoding="utf-8") as f:
        scenarios = (yaml.safe_load(f) or {}).get("scenarios") or []
    positives = {s["id"]: {str(g).lower() for g in s.get("positive_guids") or []} for s in scenarios}
    reports: List[ChainReport] = []
    for scenario in scenarios:
        sid = scenario["id"]
        neutral = set().union(*(g for other, g in positives.items() if other != sid))
        for path in _expand(scenario.get("chain_files") or []):
            if not os.path.exists(path):
                skipped_out.append(f"[{sid}] correlation rule file not found: {path}")
                continue
            chains, skipped = load_chain_rules(path)
            skipped_out += [f"[{sid}] skipped '{title}': {why}" for title, why in skipped]
            reports += [evaluate_chain(c, events, sid, positives[sid], neutral) for c in chains]
    return reports


def main() -> None:
    ap = argparse.ArgumentParser(description="Backtest Sigma correlation rules on a Sysmon log (JSONL)")
    ap.add_argument("--log", required=True)
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--labels", help="scenarios/labels.yaml (reads chain_files, TP/FP scoring)")
    group.add_argument("--rules", nargs="+", help="correlation rule .yml files/glob patterns (match counts only)")
    ap.add_argument("--show", type=int, default=5)
    ap.add_argument("--json", default=None)
    args = ap.parse_args()

    events = load_events(args.log)
    print(f"Read {len(events)} events from {args.log}\n")
    skipped: List[str] = []
    if args.labels:
        reports = run_labelled_chains(events, args.labels, skipped)
    else:
        reports = []
        for path in _expand(args.rules):
            chains, bad = load_chain_rules(path)
            skipped += [f"skipped '{title}': {why}" for title, why in bad]
            reports += [evaluate_chain(c, events) for c in chains]

    for report in reports:
        print(format_chain_report(report, args.show), "\n")
    for message in skipped:
        print(f"! {message}")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump([report_to_dict(r) for r in reports], f, ensure_ascii=False, indent=2)
        print(f"\nSaved: {args.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
