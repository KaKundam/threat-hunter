import json
from datetime import timedelta

import pytest

from src.agent.assess import _norm
from src.agent.chain_gen import build_chain_rule
from src.eval.backtest import LogEvent, UnsupportedRule
from src.eval.chain_backtest import (compile_chain, evaluate_chain, load_chain_rules, parse_timespan,
                                     run_labelled_chains)
from tests.test_chain_gen import TRACE, assessment, good_chain

ATTACK = "{aaaaaaaa-0000-0000-0000-000000000001}"
OTHER_ATTACK = "{aaaaaaaa-0000-0000-0000-000000000002}"
BENIGN = "{bbbbbbbb-0000-0000-0000-000000000001}"
LATE = "{bbbbbbbb-0000-0000-0000-000000000002}"
BACKWARDS = "{bbbbbbbb-0000-0000-0000-000000000003}"
NO_NET = "{bbbbbbbb-0000-0000-0000-000000000004}"
HASH = "B4E7BC24BF3F5C3DA2EB6E9EC5EC10F90099DEFA91B820F2F3FC70DD9E4785C4"


def create(guid, time, image=r"C:\Users\u\AppData\Local\Temp\updater.exe", parent=None, sha=HASH):
    return LogEvent(1, "H", time, guid, {"ProcessGuid": guid, "Image": image, "Hashes": f"SHA256={sha}",
                                         "ParentProcessGuid": parent or "{parent}"})


def connect(guid, time, image=r"C:\Users\u\AppData\Local\Temp\updater.exe"):
    return LogEvent(3, "H", time, guid, {"ProcessGuid": guid, "Image": image, "DestinationIp": "1.2.3.4"})


def registry(guid, time, image, target=r"HKU\x\Software\Microsoft\Windows\CurrentVersion\Run\Evil"):
    return LogEvent(13, "H", time, guid, {"ProcessGuid": guid, "Image": image, "TargetObject": target,
                                          "EventType": "SetValue"})


EVENTS = [
    # attack: process creation, then an outbound connection 1 second later
    create(ATTACK, "2026-11-23 09:58:51.727"), connect(ATTACK, "2026-11-23 09:58:52.138"),
    # benign: same image in Temp but NO network connection (the single step-1 rule still matches it)
    create(NO_NET, "2026-11-23 10:00:00.000"),
    # benign: connection 2 hours after creation (outside the 10-minute timespan)
    create(LATE, "2026-11-23 10:00:00.000"), connect(LATE, "2026-11-23 12:00:00.000"),
    # benign: connection BEFORE creation (wrong order)
    connect(BACKWARDS, "2026-11-23 09:00:00.000"), create(BACKWARDS, "2026-11-23 09:05:00.000"),
    # another process, not a renamed powershell (different hash), with a connection
    create(BENIGN, "2026-11-23 09:30:00.000", sha="00" * 32), connect(BENIGN, "2026-11-23 09:30:01.000"),
]


def build_yaml(chain=None):
    result = build_chain_rule(chain or good_chain(), assessment(), _norm(TRACE))
    assert result.errors == [], result.errors
    return result.yaml


def compiled(tmp_path, chain=None):
    path = tmp_path / "x.chain.yml"
    path.write_text(build_yaml(chain), encoding="utf-8")
    chains, skipped = load_chain_rules(str(path))
    assert skipped == [] and len(chains) == 1
    return chains[0]


def test_parse_timespan():
    assert parse_timespan("10m") == timedelta(minutes=10)
    assert parse_timespan("2h") == timedelta(hours=2)
    assert parse_timespan("30s") == timedelta(seconds=30)
    with pytest.raises(UnsupportedRule):
        parse_timespan("soon")


def test_chain_matches_only_the_full_ordered_sequence_within_timespan(tmp_path):
    chain = compiled(tmp_path)
    report = evaluate_chain(chain, EVENTS)
    assert [m.anchor for m in report.matches] == [ATTACK.lower()]
    assert [e.event_id for e in report.matches[0].events] == [1, 3]
    assert report.step_counts == [4, 4]


def test_single_event_rule_would_match_more_than_the_chain(tmp_path):
    """The proposal's argument: step 1 alone also matches NO_NET, LATE and BACKWARDS."""
    chain = compiled(tmp_path)
    step1 = chain.steps[0]
    singles = [e for e in EVENTS if e.event_id in step1.rule.event_ids and step1.rule.predicate(e.fields)]
    assert len(singles) == 4
    assert len(evaluate_chain(chain, EVENTS).matches) == 1


def test_labelled_scoring_tp_fp_neutral(tmp_path):
    chain = compiled(tmp_path)
    report = evaluate_chain(chain, EVENTS, "s1", {ATTACK.lower()}, set())
    assert (report.tp, report.fp, report.neutral, report.positives) == (1, 0, 0, 1)
    assert report.recall == 1 and report.precision == 1

    # if the labels say ATTACK is benign, the match is an FP
    report = evaluate_chain(chain, EVENTS, "s1", {OTHER_ATTACK.lower()}, set())
    assert (report.tp, report.fp, report.positives) == (0, 1, 0)

    # belonging to another scenario: neutral
    report = evaluate_chain(chain, EVENTS, "s1", {OTHER_ATTACK.lower()}, {ATTACK.lower()})
    assert (report.fp, report.neutral) == (0, 1)


def test_unordered_chain_ignores_order(tmp_path):
    chain = compiled(tmp_path)
    chain.ordered = False
    anchors = [m.anchor for m in evaluate_chain(chain, EVENTS).matches]
    assert ATTACK.lower() in anchors and BACKWARDS.lower() in anchors
    assert LATE.lower() not in anchors            # still excluded: outside the timespan


def test_child_chain_uses_parent_guid_alias(tmp_path):
    chain_spec = good_chain()
    chain_spec["steps"] = [
        {"label": "dropper writes Run key", "who": "anchor", "logsource_category": "registry_set",
         "selection": [{"field": "TargetObject", "op": "contains", "values": ["\\CurrentVersion\\Run\\"]},
                       {"field": "Image", "op": "contains", "values": ["\\Temp\\"]}]},
        {"label": "dropper spawns powershell", "who": "anchor_child", "logsource_category": "process_creation",
         "selection": [{"field": "Image", "op": "endswith", "values": ["\\powershell.exe"]}]},
    ]
    chain = compiled(tmp_path, chain_spec)
    assert [s.key_field for s in chain.steps] == ["ProcessGuid", "ParentProcessGuid"]

    dropper = "{dddddddd-0000-0000-0000-000000000001}"
    child = "{dddddddd-0000-0000-0000-000000000002}"
    events = [
        registry(dropper, "2026-11-23 09:00:00.000", r"C:\Users\u\AppData\Local\Temp\drop.exe"),
        create(child, "2026-11-23 09:00:05.000", image=r"C:\Windows\System32\powershell.exe", parent=dropper),
        # unknown process spawns powershell but writes no Run key: no match
        create("{eeee}", "2026-11-23 09:01:00.000", image=r"C:\Windows\System32\powershell.exe",
               parent="{someone}"),
    ]
    report = evaluate_chain(chain, events, "s", {child.lower()}, set())
    assert [m.anchor for m in report.matches] == [dropper.lower()]
    assert (report.tp, report.fp) == (1, 0)          # TP because the child process is part of the match


def test_unsupported_correlation_types_are_skipped_not_guessed(tmp_path):
    text = build_yaml().replace("temporal_ordered", "event_count")
    path = tmp_path / "x.yml"
    path.write_text(text, encoding="utf-8")
    chains, skipped = load_chain_rules(str(path))
    assert chains == [] and "event_count" in skipped[0][1]


def test_missing_base_rule_is_reported(tmp_path):
    docs = build_yaml().split("\n---\n")
    path = tmp_path / "x.yml"
    path.write_text("\n---\n".join([docs[0], docs[2]]), encoding="utf-8")   # base rule of step 2 is missing
    chains, skipped = load_chain_rules(str(path))
    assert chains == [] and "referenced" in skipped[0][1]


def test_run_labelled_chains(tmp_path):
    rule_path = tmp_path / "s1.chain.yml"
    rule_path.write_text(build_yaml(), encoding="utf-8")
    labels = tmp_path / "labels.yaml"
    labels.write_text(
        "scenarios:\n"
        "  - id: s1\n"
        f"    chain_files: ['{rule_path.as_posix()}']\n"
        f"    positive_guids: ['{ATTACK}']\n"
        "  - id: s2\n"
        f"    positive_guids: ['{OTHER_ATTACK}']\n", encoding="utf-8")
    skipped = []
    reports = run_labelled_chains(EVENTS, str(labels), skipped)
    assert skipped == [] and len(reports) == 1
    assert (reports[0].tp, reports[0].fp, reports[0].scenario) == (1, 0, "s1")
