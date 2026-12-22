"""Backtest Sigma rules on raw Sysmon logs (JSONL) and score them against ground-truth labels.

Approach: rules are read from the YAML file itself (exactly what would be deployed) and evaluated
on every raw Sysmon event (using Sigma field names such as Image, CommandLine, Hashes...). The
evaluator supports the Sigma subset needed by the generated rules and by most simple SigmaHQ
rules; anything else (aggregation, windash, base64...) is reported as "unsupported", never guessed.

Labels (scenarios/labels.yaml): each scenario lists rule files and the attack ProcessGuids.
  - Events of processes in positive_guids are true positives that must be detected.
  - Events of the positive_guids of ANOTHER scenario are neutral (not counted as errors).
  - Every other event is benign: a rule matching it is a false positive (FP).

Run from the project root, inside .venv:
    python -m src.eval.backtest --log data/raw/sysmon_test.jsonl --labels scenarios/labels.yaml
    python -m src.eval.backtest --log data/raw/sysmon_test.jsonl --rules "data/out/*.sigma.yml"
"""
import argparse
import fnmatch
import glob
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

import yaml

# Sigma log source category -> Sysmon Event IDs the rule applies to.
CATEGORY_EVENT_IDS: Dict[str, Set[int]] = {
    "process_creation": {1},
    "network_connection": {3},
    "file_event": {11},
    "registry_set": {13},
    "registry_add": {12},
    "registry_delete": {12},
    "registry_rename": {14},
    "registry_event": {12, 13, 14},
    "dns_query": {22},
}

Predicate = Callable[[Dict[str, str]], bool]


class UnsupportedRule(Exception):
    """The rule uses a Sigma feature this evaluator does not support."""


# ------------------------------------------------------------ log reading

@dataclass
class LogEvent:
    event_id: int
    host: str
    time: str
    guid: Optional[str]            # ProcessGuid, lower case
    fields: Dict[str, str]


def _to_str(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def load_events(path: str) -> List[LogEvent]:
    events: List[LogEvent] = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
                event = raw.get("Event", raw)
                system = event["System"]
                eid = system["EventID"]
                if isinstance(eid, dict):
                    eid = eid.get("#text")
                data = event.get("EventData") or {}
                fields = {k: _to_str(v) for k, v in data.items() if v is not None}
                guid = fields.get("ProcessGuid")
                events.append(LogEvent(
                    event_id=int(eid),
                    host=str(system.get("Computer", "?")),
                    time=str(fields.get("UtcTime") or system["TimeCreated"]["#attributes"]["SystemTime"]),
                    guid=guid.lower() if guid else None,
                    fields=fields,
                ))
            except (KeyError, ValueError, TypeError, AttributeError):
                continue  # malformed line: skip
    return events


# ------------------------------------------------------------ Sigma values -> regular expressions

def _parse_sigma_string(value: str) -> List[Tuple[str, str]]:
    """Split a Sigma string into literal / '*' / '?' tokens using pySigma escaping rules."""
    parts: List[Tuple[str, str]] = []
    escaped = False
    for ch in value:
        if escaped:
            if ch in "*?\\":
                parts.append(("lit", ch))
            else:                                   # ordinary \x: the backslash is a literal character
                parts.extend([("lit", "\\"), ("lit", ch)])
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == "*":
            parts.append(("any", ""))
        elif ch == "?":
            parts.append(("one", ""))
        else:
            parts.append(("lit", ch))
    if escaped:
        parts.append(("lit", "\\"))
    return parts


def _compile_value(value: str, mode: str) -> "re.Pattern[str]":
    body = "".join(".*" if kind == "any" else "." if kind == "one" else re.escape(ch)
                   for kind, ch in _parse_sigma_string(value))
    pattern = {"equals": f"^{body}$", "contains": body,
               "startswith": f"^{body}", "endswith": f"{body}$"}[mode]
    return re.compile(pattern, re.IGNORECASE | re.DOTALL)


_SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "i"}


def _compile_field(key: str, raw_value: Any) -> Predicate:
    name, *modifiers = key.split("|")
    modifiers = [m.lower() for m in modifiers]
    unsupported = [m for m in modifiers if m not in _SUPPORTED_MODIFIERS]
    if unsupported:
        raise UnsupportedRule(f"unsupported modifier: {'|'.join(unsupported)} (field {name})")

    values = raw_value if isinstance(raw_value, list) else [raw_value]
    matchers: List[Callable[[str], bool]] = []
    for value in values:
        if value is None:
            matchers.append(lambda s: s == "")      # null: empty field
            continue
        text = _to_str(value)
        if "re" in modifiers:
            flags = re.IGNORECASE if "i" in modifiers else 0
            matchers.append(re.compile(text, flags).search)
            continue
        mode = ("contains" if "contains" in modifiers else
                "startswith" if "startswith" in modifiers else
                "endswith" if "endswith" in modifiers else "equals")
        matchers.append(_compile_value(text, mode).search)

    combine = all if "all" in modifiers else any

    def predicate(fields: Dict[str, str]) -> bool:
        if name not in fields:
            return any(m("") for m in matchers) if raw_value is None else False
        return combine(bool(m(fields[name])) for m in matchers)

    return predicate


def _compile_selection(selection: Any) -> Predicate:
    if isinstance(selection, dict):
        predicates = [_compile_field(k, v) for k, v in selection.items()]
        return lambda fields: all(p(fields) for p in predicates)
    if isinstance(selection, list) and selection and all(isinstance(x, dict) for x in selection):
        alternatives = [_compile_selection(x) for x in selection]
        return lambda fields: any(p(fields) for p in alternatives)
    raise UnsupportedRule("keyword selections are not supported")


# ------------------------------------------------------------ condition expressions

class _Condition:
    """Parser: not > and > or, parentheses, and '1 of' / 'all of' with '*' name patterns or 'them'."""

    def __init__(self, text: str, selections: Dict[str, Predicate]):
        if "|" in text:
            raise UnsupportedRule("conditions with aggregation (|) are not supported")
        self.tokens = re.findall(r"\(|\)|[^\s()]+", text)
        self.pos = 0
        self.selections = selections

    def parse(self) -> Predicate:
        predicate = self._or()
        if self.pos != len(self.tokens):
            raise UnsupportedRule(f"unsupported condition at: {self.tokens[self.pos]!r}")
        return predicate

    def _peek(self) -> Optional[str]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _take(self) -> str:
        token = self._peek()
        if token is None:
            raise UnsupportedRule("unexpected end of condition")
        self.pos += 1
        return token

    def _or(self) -> Predicate:
        left = self._and()
        while (self._peek() or "").lower() == "or":
            self.pos += 1
            right = self._and()
            left = (lambda a, b: lambda f: a(f) or b(f))(left, right)
        return left

    def _and(self) -> Predicate:
        left = self._not()
        while (self._peek() or "").lower() == "and":
            self.pos += 1
            right = self._not()
            left = (lambda a, b: lambda f: a(f) and b(f))(left, right)
        return left

    def _not(self) -> Predicate:
        if (self._peek() or "").lower() == "not":
            self.pos += 1
            inner = self._not()
            return lambda f: not inner(f)
        return self._atom()

    def _atom(self) -> Predicate:
        token = self._take()
        if token == "(":
            inner = self._or()
            if self._take() != ")":
                raise UnsupportedRule("missing closing parenthesis in condition")
            return inner
        nxt = self._peek()
        if token.lower() in ("1", "all", "any") and nxt is not None and nxt.lower() == "of":
            self.pos += 1
            pattern = self._take()
            names = (list(self.selections) if pattern.lower() == "them"
                     else [n for n in self.selections if fnmatch.fnmatchcase(n, pattern)])
            if not names:
                raise UnsupportedRule(f"no selection matches pattern {pattern!r}")
            preds = [self.selections[n] for n in names]
            if token.lower() == "all":
                return lambda f: all(p(f) for p in preds)
            return lambda f: any(p(f) for p in preds)
        if token not in self.selections:
            raise UnsupportedRule(f"condition references an unknown selection: {token!r}")
        return self.selections[token]


# ------------------------------------------------------------ rule compilation

@dataclass
class CompiledRule:
    title: str
    source: str
    category: str
    event_ids: Set[int]
    predicate: Predicate
    level: str = "?"


def compile_rule(doc: dict, source: str) -> CompiledRule:
    category = (doc.get("logsource") or {}).get("category")
    if category not in CATEGORY_EVENT_IDS:
        raise UnsupportedRule(f"logsource.category {category!r} is not supported")
    detection = doc.get("detection")
    if not isinstance(detection, dict) or "condition" not in detection:
        raise UnsupportedRule("missing detection.condition")

    selections = {name: _compile_selection(body) for name, body in detection.items()
                  if name not in ("condition", "timeframe")}
    condition = detection["condition"]
    conditions = condition if isinstance(condition, list) else [condition]
    predicates = [_Condition(str(c), selections).parse() for c in conditions]
    predicate = (lambda f: any(p(f) for p in predicates))
    return CompiledRule(title=str(doc.get("title", "?")), source=source, category=category,
                        event_ids=CATEGORY_EVENT_IDS[category], predicate=predicate,
                        level=str(doc.get("level", "?")))


def load_rules(path: str) -> Tuple[List[CompiledRule], List[Tuple[str, str]]]:
    """Read every rule of a (possibly multi-document) YAML file. Returns (rules, [(title, skip reason)])."""
    rules: List[CompiledRule] = []
    skipped: List[Tuple[str, str]] = []
    with open(path, encoding="utf-8") as f:
        docs = [d for d in yaml.safe_load_all(f) if isinstance(d, dict)]
    for doc in docs:
        try:
            rules.append(compile_rule(doc, path))
        except UnsupportedRule as exc:
            skipped.append((str(doc.get("title", "?")), str(exc)))
        except re.error as exc:
            skipped.append((str(doc.get("title", "?")), f"invalid regex: {exc}"))
    return rules, skipped


# ------------------------------------------------------------ scoring

@dataclass
class RuleReport:
    title: str
    source: str
    scenario: str
    category: str
    evaluated: int                                  # events of the rule's log source
    positives: Optional[int]                        # events to detect (None = unlabelled)
    matches: List[Tuple[LogEvent, str]] = field(default_factory=list)   # (event, TP/FP/neutral/match)
    tp: Optional[int] = None
    fp: Optional[int] = None
    neutral: int = 0
    missing_positives: List[str] = field(default_factory=list)          # labelled GUIDs absent from the log
    neutral_pool: int = 0                                               # neutral events in the log source

    @property
    def recall(self) -> Optional[float]:
        if not self.positives:
            return None
        return (self.tp or 0) / self.positives

    @property
    def precision(self) -> Optional[float]:
        if self.tp is None or self.fp is None or (self.tp + self.fp) == 0:
            return None
        return self.tp / (self.tp + self.fp)



def evaluate_rule(rule: CompiledRule, events: Iterable[LogEvent], scenario: str = "-",
                  positive_guids: Optional[Set[str]] = None,
                  neutral_guids: Optional[Set[str]] = None) -> RuleReport:
    pool = [e for e in events if e.event_id in rule.event_ids]
    labelled = positive_guids is not None
    positive_guids = positive_guids or set()
    neutral_guids = neutral_guids or set()

    report = RuleReport(title=rule.title, source=rule.source, scenario=scenario,
                        category=rule.category, evaluated=len(pool),
                        positives=(sum(1 for e in pool if e.guid in positive_guids)
                                   if labelled else None))
    report.neutral_pool = sum(1 for e in pool if e.guid in neutral_guids)
    if labelled:
        report.tp = report.fp = 0
        present = {e.guid for e in events}
        report.missing_positives = sorted(g for g in positive_guids if g not in present)

    for event in pool:
        if not rule.predicate(event.fields):
            continue
        if not labelled:
            report.matches.append((event, "match"))
        elif event.guid in positive_guids:
            report.tp += 1
            report.matches.append((event, "TP"))
        elif event.guid in neutral_guids:
            report.neutral += 1
            report.matches.append((event, "neutral"))
        else:
            report.fp += 1
            report.matches.append((event, "FP"))
    return report


def _short(text: Optional[str], limit: int = 110) -> str:
    text = (text or "").replace("\n", " ")
    return text if len(text) <= limit else text[:limit] + "..."


def _event_summary(event: LogEvent) -> str:
    f = event.fields
    if event.event_id == 1:
        return f"{f.get('Image', '?')}  cmd={_short(f.get('CommandLine'))}"
    if event.event_id == 3:
        return f"{f.get('Image', '?')} -> {f.get('DestinationIp')}:{f.get('DestinationPort')}"
    if event.event_id in (12, 13, 14):
        return f"{f.get('Image', '?')} {f.get('EventType', '')} {_short(f.get('TargetObject'))}"
    if event.event_id == 11:
        return f"{f.get('Image', '?')} created {_short(f.get('TargetFilename'))}"
    if event.event_id == 22:
        return f"{f.get('Image', '?')} DNS {f.get('QueryName')}"
    return _short(str(f))


def format_report(report: RuleReport, show: int = 8) -> str:
    lines = [f"Rule: {report.title}", f"  scenario: {report.scenario} | log source: {report.category} | "
             f"file: {os.path.basename(report.source)}"]
    lines.append(f"  events evaluated: {report.evaluated} | matches: {len(report.matches)}")
    if report.tp is not None:
        recall = "n/a" if report.recall is None else f"{report.recall:.0%}"
        precision = "n/a" if report.precision is None else f"{report.precision:.0%}"
        benign = max(report.evaluated - (report.positives or 0) - report.neutral_pool, 0)
        rate = f"{report.fp / benign * 1000:.1f}" if benign else "n/a"
        lines.append(f"  TP={report.tp}/{report.positives}  (recall {recall}) | FP={report.fp}  "
                     f"(precision {precision}; {rate} FP per 1,000 benign events) | neutral={report.neutral}")
        for guid in report.missing_positives:
            lines.append(f"  ! labelled GUID not present in the log: {guid}")
    for event, label in report.matches[:show]:
        lines.append(f"    [{label}] {event.time}  {_event_summary(event)}")
    if len(report.matches) > show:
        lines.append(f"    ... and {len(report.matches) - show} more match(es)")
    return "\n".join(lines)


def report_to_dict(report: RuleReport) -> dict:
    return {
        "title": report.title, "source": report.source, "scenario": report.scenario,
        "category": report.category, "evaluated": report.evaluated, "positives": report.positives,
        "tp": report.tp, "fp": report.fp, "neutral": report.neutral,
        "recall": report.recall, "precision": report.precision,
        "matches": [{"time": e.time, "event_id": e.event_id, "label": label,
                     "summary": _event_summary(e)} for e, label in report.matches],
    }


# ------------------------------------------------------------ command line

def _expand(patterns: Iterable[str]) -> List[str]:
    paths: List[str] = []
    for pattern in patterns:
        found = sorted(glob.glob(pattern))
        paths.extend(found if found else [pattern])
    return paths


def run_labelled(events: List[LogEvent], labels_path: str,
                 skipped_out: List[str]) -> List[RuleReport]:
    with open(labels_path, encoding="utf-8") as f:
        scenarios = (yaml.safe_load(f) or {}).get("scenarios") or []
    positives_by_scenario = {
        s["id"]: {str(g).lower() for g in s.get("positive_guids") or []} for s in scenarios}

    reports: List[RuleReport] = []
    for scenario in scenarios:
        sid = scenario["id"]
        positive = positives_by_scenario[sid]
        neutral = set().union(*(g for other, g in positives_by_scenario.items() if other != sid))
        for path in _expand(scenario.get("rule_files") or []):
            if not os.path.exists(path):
                skipped_out.append(f"[{sid}] rule file not found: {path}")
                continue
            rules, skipped = load_rules(path)
            skipped_out += [f"[{sid}] skipped '{title}': {why}" for title, why in skipped]
            reports += [evaluate_rule(r, events, sid, positive, neutral) for r in rules]
    return reports


def main() -> None:
    ap = argparse.ArgumentParser(description="Backtest Sigma rules on a Sysmon log (JSONL)")
    ap.add_argument("--log", required=True, help="raw Sysmon JSONL file")
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--labels", help="label file scenarios/labels.yaml (TP/FP scoring)")
    group.add_argument("--rules", nargs="+", help=".yml rule files/glob patterns (match counts only)")
    ap.add_argument("--show", type=int, default=8, help="matching events shown per rule")
    ap.add_argument("--json", default=None, help="save the results to a JSON file")
    args = ap.parse_args()

    events = load_events(args.log)
    print(f"Read {len(events)} events from {args.log}\n")

    skipped: List[str] = []
    if args.labels:
        reports = run_labelled(events, args.labels, skipped)
    else:
        reports = []
        for path in _expand(args.rules):
            rules, bad = load_rules(path)
            skipped += [f"skipped '{title}': {why}" for title, why in bad]
            reports += [evaluate_rule(r, events) for r in rules]

    for report in reports:
        print(format_report(report, args.show), "\n")
    for message in skipped:
        print(f"! {message}")

    labelled = [r for r in reports if r.tp is not None]
    if labelled:
        print("\n=== SUMMARY ===")
        for r in labelled:
            recall = "n/a" if r.recall is None else f"{r.recall:.0%}"
            precision = "n/a" if r.precision is None else f"{r.precision:.0%}"
            print(f"  {r.scenario:<28} TP={r.tp} FP={r.fp}  recall={recall} precision={precision}  | {r.title}")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump([report_to_dict(r) for r in reports], f, ensure_ascii=False, indent=2)
        print(f"\nSaved: {args.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
