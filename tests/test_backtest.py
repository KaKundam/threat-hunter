import json
import os
import tempfile

import pytest

from src.eval.backtest import (
    LogEvent,
    UnsupportedRule,
    _compile_value,
    compile_rule,
    evaluate_rule,
    load_events,
    load_rules,
    run_labelled,
)

PS_HASH = "B4E7BC24BF3F5C3DA2EB6E9EC5EC10F90099DEFA91B820F2F3FC70DD9E4785C4"
UPDATER = "{34310ace-0e5b-6b04-a600-000000000d00}"
REG_ADD = "{34310ace-0d97-6b04-a400-000000000d00}"
REG_DELETE = "{34310ace-0d9c-6b04-a500-000000000d00}"

# Hai luật do hệ thống sinh ra ở lần chạy thật (đã rút gọn phần mô tả).
RULE_RENAMED = r"""
title: Renamed PowerShell Execution from User Temp Directory
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|contains: \AppData\Local\Temp\
    Hashes|contains: SHA256=b4e7bc24bf3f5c3da2eb6e9ec5ec10f90099defa91b820f2f3fc70dd9e4785c4
  filter:
    Image|endswith: \powershell.exe
  condition: selection and not filter
level: high
"""

RULE_RUNKEY = r"""
title: Registry Run Key Persistence via Reg.exe
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: \reg.exe
    CommandLine|contains: \Software\Microsoft\Windows\CurrentVersion\Run
  condition: selection
level: medium
"""


def ev(event_id=1, guid="{x}", **fields):
    return LogEvent(event_id=event_id, host="H", time="2026-11-23 09:00:00.000",
                    guid=guid.lower(), fields={"ProcessGuid": guid, **fields})


def doc(selection, condition, category="process_creation"):
    return {"title": "t", "logsource": {"category": category, "product": "windows"},
            "detection": {**selection, "condition": condition}}


def matches(rule_doc, event):
    return compile_rule(rule_doc, "mem").predicate(event.fields)


# ---------------------------------------------------------------- giá trị Sigma

def test_value_modes_and_wildcards():
    assert _compile_value("abc", "equals").search("ABC")                # không phân biệt hoa thường
    assert not _compile_value("abc", "equals").search("xabc")
    assert _compile_value("abc", "contains").search("xxABCxx")
    assert _compile_value("abc", "startswith").search("abcdef")
    assert not _compile_value("abc", "startswith").search("xabc")
    assert _compile_value("abc", "endswith").search("xxabc")
    assert _compile_value("a*c", "equals").search("a---c")
    assert _compile_value("a?c", "equals").search("abc")
    assert not _compile_value("a?c", "equals").search("abbc")


def test_backslash_handling_follows_sigma_rules():
    assert _compile_value("\\AppData\\Local\\Temp\\", "contains").search(
        r"C:\Users\REM\AppData\Local\Temp\updater.exe")               # \A \L \T... là ký tự thật
    assert _compile_value(r"a\*b", "equals").search("a*b")            # \* = dấu * thật
    assert not _compile_value(r"a\*b", "equals").search("aXb")
    assert _compile_value("\\reg.exe", "endswith").search(r"C:\Windows\System32\reg.exe")


# ---------------------------------------------------------------- chọn lọc và condition

def test_and_across_keys_or_across_values_and_all_modifier():
    sel = {"selection": {"Image|endswith": ["\\a.exe", "\\b.exe"], "CommandLine|contains": "go"}}
    d = doc(sel, "selection")
    assert matches(d, ev(Image="C:\\x\\b.exe", CommandLine="go now"))
    assert not matches(d, ev(Image="C:\\x\\c.exe", CommandLine="go now"))
    assert not matches(d, ev(Image="C:\\x\\a.exe", CommandLine="stop"))
    assert not matches(d, ev(Image="C:\\x\\a.exe"))                    # thiếu trường: không khớp

    every = doc({"s": {"CommandLine|contains|all": ["-enc", "bypass"]}}, "s")
    assert matches(every, ev(CommandLine="x -enc y -bypass"))
    assert not matches(every, ev(CommandLine="x -enc y"))


def test_condition_operators_precedence_and_quantifiers():
    sels = {"a": {"Image": "A"}, "b": {"Image": "B"}, "c": {"Image": "C"}}
    assert matches(doc(sels, "a or b and c"), ev(Image="A"))           # and mạnh hơn or
    assert not matches(doc(sels, "(a or b) and c"), ev(Image="A"))
    assert matches(doc(sels, "not a"), ev(Image="B"))
    assert matches(doc(sels, "1 of a*"), ev(Image="A"))
    assert matches(doc({"s1": {"Image": "A"}, "s2": {"CommandLine": "x"}}, "all of s*"),
                   ev(Image="A", CommandLine="x"))
    assert not matches(doc({"s1": {"Image": "A"}, "s2": {"CommandLine": "x"}}, "all of them"),
                       ev(Image="A"))
    assert matches(doc(sels, "1 of them"), ev(Image="C"))


def test_unsupported_features_are_reported_not_guessed():
    with pytest.raises(UnsupportedRule):
        compile_rule(doc({"s": {"Image": "A"}}, "s | count() > 3"), "mem")
    with pytest.raises(UnsupportedRule):
        compile_rule(doc({"s": {"CommandLine|windash|contains": "-enc"}}, "s"), "mem")
    with pytest.raises(UnsupportedRule):
        compile_rule(doc({"s": {"Image": "A"}}, "missing"), "mem")
    with pytest.raises(UnsupportedRule):
        compile_rule(doc({"s": {"Image": "A"}}, "s", category="image_load"), "mem")


# ---------------------------------------------------------------- toàn trình với luật thật

def write(directory, name, content):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    return path


def sysmon_line(record_id, event_id, **data):
    return json.dumps({"Event": {"System": {
        "EventID": event_id, "EventRecordID": record_id, "Computer": "H",
        "TimeCreated": {"#attributes": {"SystemTime": "2026-11-23T09:00:00.000Z"}}},
        "EventData": {"UtcTime": "2026-11-23 09:00:00.000", **data}}})


def build_log(directory):
    reg = r"C:\Windows\System32\reg.exe"
    lines = [
        sysmon_line(1, 1, ProcessGuid="{aaaa}", Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                    CommandLine="powershell", Hashes=f"MD5=1,SHA256={PS_HASH},IMPHASH=2"),
        sysmon_line(2, 1, ProcessGuid=UPDATER, Image=r"C:\Users\REM\AppData\Local\Temp\updater.exe",
                    CommandLine="updater.exe -c x", Hashes=f"MD5=1,SHA256={PS_HASH},IMPHASH=2"),
        sysmon_line(3, 1, ProcessGuid=REG_ADD, Image=reg,
                    CommandLine=r'"C:\Windows\system32\reg.exe" add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /t REG_SZ /d notepad.exe /f'),
        sysmon_line(4, 1, ProcessGuid=REG_DELETE, Image=reg,
                    CommandLine=r'"C:\Windows\system32\reg.exe" delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v LabTest /f'),
        sysmon_line(5, 1, ProcessGuid="{bbbb}", Image=reg,
                    CommandLine=r'reg.exe query HKLM\SOFTWARE\Vendor /v Version'),
        sysmon_line(6, 1, ProcessGuid="{cccc}", Image=r"C:\Program Files\App\app.exe", CommandLine="app.exe"),
        sysmon_line(7, 3, ProcessGuid=UPDATER, Image=r"C:\Users\REM\AppData\Local\Temp\updater.exe",
                    Initiated=True, DestinationIp="192.168.150.1", DestinationPort=8000),
        "không phải json",
    ]
    return write(directory, "log.jsonl", "\n".join(lines) + "\n")


def test_load_events_normalises_types_and_skips_bad_lines():
    with tempfile.TemporaryDirectory() as d:
        events = load_events(build_log(d))
    assert len(events) == 7
    net = [e for e in events if e.event_id == 3][0]
    assert net.fields["Initiated"] == "true" and net.fields["DestinationPort"] == "8000"
    assert net.guid == UPDATER.lower()


def test_real_generated_rules_scored_against_labels():
    with tempfile.TemporaryDirectory() as d:
        log = build_log(d)
        r1 = write(d, "s1.sigma.yml", RULE_RENAMED)
        r2 = write(d, "s2.sigma.yml", RULE_RUNKEY)
        labels = write(d, "labels.yaml", f"""
scenarios:
  - id: s1
    rule_files: ["{r1.replace(chr(92), '/')}"]
    positive_guids: ["{UPDATER}"]
  - id: s2
    rule_files: ["{r2.replace(chr(92), '/')}"]
    positive_guids: ["{REG_ADD}"]
""")
        events = load_events(log)
        skipped = []
        reports = {r.scenario: r for r in run_labelled(events, labels, skipped)}

    assert skipped == []
    # Luật 1: chỉ bắt updater.exe; powershell.exe thật bị filter loại trừ.
    s1 = reports["s1"]
    assert (s1.tp, s1.fp, s1.positives) == (1, 0, 1)
    assert s1.recall == 1.0 and s1.precision == 1.0 and s1.evaluated == 6   # 6 sự kiện tạo tiến trình

    # Luật 2: bắt reg add (TP) nhưng cũng bắt reg delete (FP) vì không phân biệt add/delete.
    s2 = reports["s2"]
    assert (s2.tp, s2.fp) == (1, 1)
    assert s2.precision == 0.5
    labels_hit = sorted(label for _, label in s2.matches)
    assert labels_hit == ["FP", "TP"]


def test_missing_label_guid_is_reported_and_unlabelled_run_counts_matches_only():
    with tempfile.TemporaryDirectory() as d:
        events = load_events(build_log(d))
        rules, _ = load_rules(write(d, "r.yml", RULE_RUNKEY))
    report = evaluate_rule(rules[0], events, "s", {"{khong-co}"}, set())
    assert report.missing_positives == ["{khong-co}"]
    plain = evaluate_rule(rules[0], events)
    assert plain.tp is None and len(plain.matches) == 2
    assert all(label == "khớp" for _, label in plain.matches)


def test_multi_document_yaml_and_skipped_rules():
    unsupported = RULE_RUNKEY.replace("condition: selection", "condition: selection | count() > 2")
    with tempfile.TemporaryDirectory() as d:
        path = write(d, "multi.yml", RULE_RENAMED + "\n---\n" + unsupported)
        rules, skipped = load_rules(path)
    assert len(rules) == 1 and len(skipped) == 1
    assert "aggregation" in skipped[0][1]